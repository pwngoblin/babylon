package dbaudit

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	goora "github.com/sijms/go-ora/v2"
)

// Oracle is the engine name of Oracle Database.
const Oracle = "oracle"

// orPublicPackages are the packages CIS-style hardening revokes from PUBLIC: they reach the file system and the network.
var orPublicPackages = []string{"UTL_FILE", "UTL_TCP", "UTL_HTTP", "UTL_SMTP", "UTL_INADDR", "UTL_MAIL", "DBMS_JAVA", "DBMS_ADVISOR", "DBMS_XMLGEN", "DBMS_LDAP"}

// orStatements are the only statements the Oracle collector runs: SELECTs on dictionary views. The audit user needs
// CREATE SESSION and SELECT_CATALOG_ROLE; AUDIT_VIEWER and SELECT on SYS.DBA_USERS_WITH_DEFPWD for two rules.
var orStatements = []string{
	`SELECT banner_full FROM v$version`,
	`SELECT name, value FROM v$parameter WHERE name IN ('remote_os_authent', 'remote_os_roles', 'os_roles', 'audit_trail')`,
	`SELECT resource_name, limit FROM dba_profiles WHERE profile = 'DEFAULT' AND resource_name IN ('FAILED_LOGIN_ATTEMPTS', 'PASSWORD_LIFE_TIME', 'PASSWORD_REUSE_MAX', 'PASSWORD_VERIFY_FUNCTION', 'PASSWORD_LOCK_TIME')`,
	`SELECT table_name FROM dba_tab_privs WHERE grantee = 'PUBLIC' AND privilege = 'EXECUTE' AND table_name IN ('` + strings.Join(orPublicPackages, "','") + `')`,
	`SELECT p.grantee, u.oracle_maintained, u.account_status FROM dba_role_privs p JOIN dba_users u ON u.username = p.grantee WHERE p.granted_role = 'DBA'`,
	`SELECT d.username, u.account_status FROM dba_users_with_defpwd d JOIN dba_users u ON u.username = d.username`,
	`SELECT COUNT(*) FROM audit_unified_enabled_policies`,
	`SELECT network_service_banner FROM v$session_connect_info WHERE sid = SYS_CONTEXT('USERENV', 'SID')`,
}

// orReadOnly starts every audit transaction: the only statement besides orStatements, and not a query.
const orReadOnly = "SET TRANSACTION READ ONLY"

// Oracle native network encryption as seen before any credential is used.
const (
	orEncRequired = "required"     // the server refuses clients that reject encryption (ORA-12660)
	orEncOptional = "not required" // a client that rejects encryption gets as far as authentication
)

func orURL(host string, port int, service, user, password string, opts map[string]string) string {
	return goora.BuildUrl(host, port, service, user, password, opts)
}

// orProbe asks the listener whether network encryption is required, without credentials: it logs in as a random,
// non-existent user with client encryption REJECTED. A server that requires encryption stops at negotiation
// (ORA-12660), before authentication; any other server answers the login itself (ORA-01017). Only the random name
// and password are ever sent, so nothing is exposed; the server may log one failed login for that name.
func orProbe(ctx context.Context, host string, port int, service string) (string, error) {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	user := "BABYLON_PROBE_" + strings.ToUpper(hex.EncodeToString(b))
	pw := hex.EncodeToString(append(b, 0x5a))
	db, err := sql.Open("oracle", orURL(host, port, service, user, pw, map[string]string{"ENCRYPTION": "REJECTED", "DATA INTEGRITY": "REJECTED", "TIMEOUT": "15"}))
	if err != nil {
		return "", err
	}
	defer db.Close()
	err = db.PingContext(ctx)
	switch {
	case err == nil:
		return "", errors.New("oracle encryption probe: a random user name was accepted") // should never happen
	case oraCode(err, 12660):
		return orEncRequired, nil
	case oraCode(err, 1017), oraCode(err, 28000):
		return orEncOptional, nil
	}
	return "", fmt.Errorf("oracle encryption probe: %w", err)
}

// oraCode reports whether err carries an Oracle error number; go-ora writes some in lower case ("ora-12660").
func oraCode(err error, n int) bool {
	return err != nil && strings.Contains(strings.ToUpper(err.Error()), fmt.Sprintf("ORA-%05d", n))
}

func collectOracle(ctx context.Context, host string, port int, c Creds) (*Facts, error) {
	if c.Database == "" {
		return nil, errors.New("the Oracle audit needs the service name: pass --db-name (for example ORCLPDB1)")
	}
	mode, err := orProbe(ctx, host, port, c.Database)
	if err != nil {
		return nil, err
	}
	// Ask for encryption so the session (and its logon) is protected whatever the server requires. A server with
	// encryption turned off entirely refuses that (ORA-12650); only then fall back, and only when allowed.
	opts := map[string]string{"ENCRYPTION": "REQUIRED", "DATA INTEGRITY": "REQUIRED", "TIMEOUT": "30"}
	encrypted := true
	db, err := orOpen(ctx, host, port, c, opts)
	if err != nil && oraCode(err, 12650) {
		if !c.AllowPlaintext {
			return nil, errors.New(plaintextHint)
		}
		encrypted = false
		opts["ENCRYPTION"], opts["DATA INTEGRITY"] = "ACCEPTED", "ACCEPTED"
		db, err = orOpen(ctx, host, port, c, opts)
	}
	if err != nil {
		return nil, err
	}
	defer db.Close()
	// go-ora has no read-only transaction option; Oracle's own statement makes the server refuse any change in it.
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, orReadOnly); err != nil {
		return nil, fmt.Errorf("starting a read-only transaction: %w", err)
	}
	f, err := oracleFacts(ctx, tx)
	if f != nil {
		if v, ok := f.Settings["session_encrypted"]; ok {
			encrypted = v == "true" // what the server reports for this session beats what was asked for
		}
		f.Encrypted = encrypted
		f.Settings["network_encryption"] = mode
	}
	return f, err
}

func orOpen(ctx context.Context, host string, port int, c Creds, opts map[string]string) (*sql.DB, error) {
	db, err := sql.Open("oracle", orURL(host, port, c.Database, c.User, c.Password, opts))
	if err != nil {
		return nil, err
	}
	if err := db.PingContext(ctx); err != nil {
		db.Close()
		return nil, err
	}
	return db, nil
}

// orAdapterRe matches the banner of an active encryption algorithm ("AES256 Encryption service adapter"); the plain
// "Encryption service" line is listed whether or not the session is encrypted.
var orAdapterRe = regexp.MustCompile(`(?i)\b(AES\d*|3?DES\d*|RC4_?\d*)\s+Encryption service adapter`)

type orQuerier interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// oracleFacts runs orStatements. Only the version is required; a view the audit user may not read records an error,
// and its rules report unknown.
func oracleFacts(ctx context.Context, q orQuerier) (*Facts, error) {
	f := &Facts{Engine: Oracle, Settings: map[string]string{}}
	if err := q.QueryRowContext(ctx, orStatements[0]).Scan(&f.Version); err != nil {
		return nil, fmt.Errorf("reading the server version: %w", err)
	}
	f.Version = strings.TrimSpace(strings.Split(f.Version, "\n")[0])
	rows := func(what, query string, each func(*sql.Rows) error) {
		r, err := q.QueryContext(ctx, query)
		if err != nil {
			f.Errors = append(f.Errors, what+": "+err.Error())
			return
		}
		defer r.Close()
		for r.Next() {
			if err := each(r); err != nil {
				f.Errors = append(f.Errors, what+": "+err.Error())
				return
			}
		}
		if err := r.Err(); err != nil {
			f.Errors = append(f.Errors, what+": "+err.Error())
			return
		}
		f.Settings["read."+what] = "ok" // rules judge only views that were read in full
	}
	rows("parameters", orStatements[1], func(r *sql.Rows) error {
		var n string
		var v sql.NullString
		if err := r.Scan(&n, &v); err != nil {
			return err
		}
		f.Settings["param."+strings.ToLower(n)] = v.String
		return nil
	})
	rows("profile", orStatements[2], func(r *sql.Rows) error {
		var n, v string
		if err := r.Scan(&n, &v); err != nil {
			return err
		}
		f.Settings["profile."+strings.ToLower(n)] = v
		return nil
	})
	var public []string
	before := len(f.Errors)
	rows("grants", orStatements[3], func(r *sql.Rows) error {
		var n string
		if err := r.Scan(&n); err != nil {
			return err
		}
		public = append(public, n)
		return nil
	})
	if len(f.Errors) == before {
		f.Settings["public_execute"] = strings.Join(public, ",")
	}
	idx := map[string]int{}
	rows("dba", orStatements[4], func(r *sql.Rows) error {
		var a Account
		var maintained, status string
		if err := r.Scan(&a.Name, &maintained, &status); err != nil {
			return err
		}
		a.Super, a.BuiltinAdmin, a.Locked, a.CanLogin = true, maintained == "Y", status != "OPEN", true
		a.Description = status
		idx[a.Name] = len(f.Accounts)
		f.Accounts = append(f.Accounts, a)
		return nil
	})
	rows("defpwd", orStatements[5], func(r *sql.Rows) error {
		var name, status string
		if err := r.Scan(&name, &status); err != nil {
			return err
		}
		if i, ok := idx[name]; ok {
			f.Accounts[i].DefaultPassword = true
			return nil
		}
		f.Accounts = append(f.Accounts, Account{Name: name, Locked: status != "OPEN", Description: status, CanLogin: true, DefaultPassword: true})
		return nil
	})
	var policies int
	if err := q.QueryRowContext(ctx, orStatements[6]).Scan(&policies); err != nil {
		f.Errors = append(f.Errors, "audit: "+err.Error())
	} else {
		f.Settings["unified_audit_policies"] = strconv.Itoa(policies)
	}
	var banners []string
	rows("session", orStatements[7], func(r *sql.Rows) error {
		var b string
		if err := r.Scan(&b); err != nil {
			return err
		}
		banners = append(banners, b)
		return nil
	})
	f.Settings["session_banner"] = strings.Join(banners, " | ")
	if len(banners) > 0 {
		f.Settings["session_encrypted"] = strconv.FormatBool(orAdapterRe.MatchString(f.Settings["session_banner"]))
	}
	return f, nil
}
