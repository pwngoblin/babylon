package dbaudit

import (
	"context"
	"database/sql"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"

	mssql "github.com/microsoft/go-mssqldb"
)

// MSSQL is the engine name of Microsoft SQL Server.
const MSSQL = "mssql"

// mssqlConfigs are the sys.configurations options the SQL Server rules read (lower-cased in Facts.Settings).
var mssqlConfigs = []string{"xp_cmdshell", "Ad Hoc Distributed Queries", "Ole Automation Procedures", "cross db ownership chaining",
	"external scripts enabled", "scan for startup procs", "remote admin connections", "clr enabled", "clr strict security"}

// msStatements are the only statements the SQL Server collector runs. All are SELECTs on catalog views and server
// properties; PWDCOMPARE compares a candidate with the stored hash inside the server (no login is attempted, and it
// only works for a login that may read password_hash, i.e. CONTROL SERVER).
var msStatements = []string{
	`SELECT CAST(SERVERPROPERTY('ProductVersion') AS nvarchar(128)), CAST(SERVERPROPERTY('Edition') AS nvarchar(128)), CAST(SERVERPROPERTY('IsIntegratedSecurityOnly') AS int), HAS_PERMS_BY_NAME(NULL, NULL, 'VIEW ANY DEFINITION'), HAS_PERMS_BY_NAME(NULL, NULL, 'CONTROL SERVER')`,
	`SELECT name, CAST(value_in_use AS int) FROM sys.configurations WHERE name IN ('` + strings.Join(mssqlConfigs, "','") + `')`,
	`SELECT name, CASE WHEN principal_id = 1 THEN 1 ELSE 0 END, is_disabled, is_policy_checked, CASE WHEN password_hash IS NULL THEN -1 WHEN PWDCOMPARE('', password_hash) = 1 THEN 1 WHEN PWDCOMPARE(name, password_hash) = 1 THEN 2 ELSE 0 END FROM sys.sql_logins`,
	`SELECT p.name, p.type_desc, p.is_disabled FROM sys.server_role_members m JOIN sys.server_principals r ON r.principal_id = m.role_principal_id JOIN sys.server_principals p ON p.principal_id = m.member_principal_id WHERE r.name = 'sysadmin'`,
}

// TDS pre-login ENCRYPTION values (MS-TDS 2.2.6.5), plus "strict" for a server that only speaks TDS 8 (TLS first).
const (
	tdsEncryptOff    = "off"           // login encrypted, then plaintext unless the client asks
	tdsEncryptOn     = "on"            // the client asked; not sent by servers to a client that offered "off"
	tdsEncryptNotSup = "not supported" // no TLS at all
	tdsEncryptReq    = "required"      // Force Encryption
	tdsEncryptStrict = "strict"        // Force Strict Encryption (TDS 8): TLS before any TDS message
)

// msPrelogin asks the server, before any login, whether it forces encryption: it sends a TDS PRELOGIN offering
// ENCRYPT_OFF and reads the ENCRYPTION option of the reply. A server that does not answer a plaintext PRELOGIN but
// completes a TLS handshake runs strict (TDS 8) encryption.
func msPrelogin(ctx context.Context, addr string) (string, error) {
	mode, err := msPreloginPlain(ctx, addr)
	if err == nil {
		return mode, nil
	}
	if ok, terr := speaksTLS(ctx, addr); terr == nil && ok {
		return tdsEncryptStrict, nil
	}
	return "", err
}

func msPreloginPlain(ctx context.Context, addr string) (string, error) {
	d := net.Dialer{Timeout: 10 * time.Second}
	c, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return "", err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := c.Write(preloginPacket()); err != nil {
		return "", err
	}
	hdr := make([]byte, 8)
	if _, err := io.ReadFull(c, hdr); err != nil {
		return "", fmt.Errorf("TDS pre-login: %w", err)
	}
	n := int(binary.BigEndian.Uint16(hdr[2:4]))
	if hdr[0] != 0x04 || n < 8 || n > 4096 {
		return "", fmt.Errorf("TDS pre-login: unexpected reply (type %#x, length %d)", hdr[0], n)
	}
	body := make([]byte, n-8)
	if _, err := io.ReadFull(c, body); err != nil {
		return "", fmt.Errorf("TDS pre-login: %w", err)
	}
	return preloginEncryption(body)
}

// preloginPacket is a PRELOGIN message with VERSION and ENCRYPTION=ENCRYPT_OFF.
func preloginPacket() []byte {
	payload := []byte{
		0x00, 0x00, 0x0b, 0x00, 0x06, // VERSION at 11, 6 bytes
		0x01, 0x00, 0x11, 0x00, 0x01, // ENCRYPTION at 17, 1 byte
		0xff,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // version 0.0.0.0, sub-build 0
		0x00, // ENCRYPT_OFF
	}
	pkt := []byte{0x12, 0x01, 0, 0, 0, 0, 0x01, 0x00}
	binary.BigEndian.PutUint16(pkt[2:4], uint16(8+len(payload)))
	return append(pkt, payload...)
}

// preloginEncryption finds the ENCRYPTION option in a PRELOGIN reply payload.
func preloginEncryption(b []byte) (string, error) {
	for i := 0; i < len(b) && b[i] != 0xff; i += 5 {
		if i+5 > len(b) {
			break
		}
		if b[i] != 0x01 {
			continue
		}
		off, ln := int(binary.BigEndian.Uint16(b[i+1:i+3])), int(binary.BigEndian.Uint16(b[i+3:i+5]))
		if ln < 1 || off >= len(b) {
			break
		}
		switch b[off] {
		case 0x00:
			return tdsEncryptOff, nil
		case 0x01:
			return tdsEncryptOn, nil
		case 0x02:
			return tdsEncryptNotSup, nil
		case 0x03:
			return tdsEncryptReq, nil
		}
		return "", fmt.Errorf("TDS pre-login: unknown encryption value %#x", b[off])
	}
	return "", errors.New("TDS pre-login: reply has no ENCRYPTION option")
}

func collectMSSQL(ctx context.Context, host string, port int, c Creds) (*Facts, error) {
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	mode, err := msPrelogin(ctx, addr)
	if err != nil {
		return nil, err
	}
	encrypt := "true"
	switch mode {
	case tdsEncryptStrict:
		encrypt = "strict"
	case tdsEncryptNotSup:
		if !c.AllowPlaintext {
			return nil, errors.New(plaintextHint)
		}
		encrypt = "disable"
	}
	dbname := c.Database
	if dbname == "" {
		dbname = "master"
	}
	q := url.Values{"database": {dbname}, "encrypt": {encrypt}, "TrustServerCertificate": {"true"}, "app name": {"babylon-audit"},
		"dial timeout": {"10"}, "connection timeout": {"30"}, "ApplicationIntent": {"ReadOnly"}}
	u := url.URL{Scheme: "sqlserver", User: url.UserPassword(c.User, c.Password), Host: addr, RawQuery: q.Encode()}
	conn, err := mssql.NewConnector(u.String())
	if err != nil {
		return nil, err
	}
	db := sql.OpenDB(conn)
	defer db.Close()
	if err := db.PingContext(ctx); err != nil {
		return nil, err
	}
	f, err := mssqlFacts(ctx, db)
	if f != nil {
		f.Encrypted = encrypt != "disable"
		f.Settings["encryption"] = mode
	}
	return f, err
}

// mssqlFacts runs msStatements. Only the first is required; the others record an error when the audit login lacks
// the privilege, and a login without VIEW ANY DEFINITION sees only itself and sa, which is recorded as an error too
// so the account rules report unknown rather than judging a partial list.
func mssqlFacts(ctx context.Context, db *sql.DB) (*Facts, error) {
	f := &Facts{Engine: MSSQL, Settings: map[string]string{}}
	var edition string
	var integrated, viewAny, control sql.NullInt64
	if err := db.QueryRowContext(ctx, msStatements[0]).Scan(&f.Version, &edition, &integrated, &viewAny, &control); err != nil {
		return nil, fmt.Errorf("reading the server version: %w", err)
	}
	if edition != "" {
		f.Version += " (" + edition + ")"
	}
	if integrated.Valid {
		f.Settings["isintegratedsecurityonly"] = strconv.FormatInt(integrated.Int64, 10)
	}
	if rows, err := db.QueryContext(ctx, msStatements[1]); err != nil {
		f.Errors = append(f.Errors, "settings: "+err.Error())
	} else {
		for rows.Next() {
			var n string
			var v int
			if rows.Scan(&n, &v) == nil {
				f.Settings[strings.ToLower(n)] = strconv.Itoa(v)
			}
		}
		rows.Close()
	}
	if viewAny.Int64 != 1 {
		f.Errors = append(f.Errors, "logins: the audit login lacks VIEW ANY DEFINITION, so it sees only some logins")
		return f, nil
	}
	idx := map[string]int{}
	if rows, err := db.QueryContext(ctx, msStatements[2]); err != nil {
		f.Errors = append(f.Errors, "logins: "+err.Error())
	} else {
		hashes := control.Int64 == 1
		for rows.Next() {
			var a Account
			var builtin, pw int
			var disabled, policy bool
			if err := rows.Scan(&a.Name, &builtin, &disabled, &policy, &pw); err != nil {
				f.Errors = append(f.Errors, "logins: "+err.Error())
				break
			}
			a.CanLogin, a.Locked, a.BuiltinAdmin, a.PolicyOff = true, disabled, builtin == 1, !policy
			if pw >= 0 {
				np, same := pw == 1, pw == 2
				a.NoPassword, a.SameAsName = &np, &same
			} else {
				hashes = false
			}
			a.AuthPlugin = "SQL_LOGIN"
			idx[a.Name] = len(f.Accounts)
			f.Accounts = append(f.Accounts, a)
		}
		rows.Close()
		if !hashes {
			f.Errors = append(f.Errors, "passwords: comparing password hashes needs CONTROL SERVER")
		}
	}
	if rows, err := db.QueryContext(ctx, msStatements[3]); err != nil {
		f.Errors = append(f.Errors, "sysadmins: "+err.Error())
	} else {
		for rows.Next() {
			var name, typ string
			var disabled bool
			if rows.Scan(&name, &typ, &disabled) != nil {
				continue
			}
			if i, ok := idx[name]; ok {
				f.Accounts[i].Super = true
				continue
			}
			f.Accounts = append(f.Accounts, Account{Name: name, AuthPlugin: typ, Super: true, Locked: disabled, CanLogin: true})
		}
		rows.Close()
	}
	return f, nil
}
