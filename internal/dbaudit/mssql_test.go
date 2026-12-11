package dbaudit

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"babylon/internal/verdict"
)

// preloginServer answers one TDS PRELOGIN with the given ENCRYPTION byte, the way SQL Server does (VERSION first).
func preloginServer(t *testing.T, enc byte) string {
	return listen(t, func(c net.Conn) {
		defer c.Close()
		hdr := make([]byte, 8)
		if _, err := io.ReadFull(c, hdr); err != nil || hdr[0] != 0x12 {
			return
		}
		body := make([]byte, int(binary.BigEndian.Uint16(hdr[2:4]))-8)
		if _, err := io.ReadFull(c, body); err != nil {
			return
		}
		payload := []byte{0x00, 0x00, 0x10, 0x00, 0x06, 0x01, 0x00, 0x16, 0x00, 0x01, 0x04, 0x00, 0x17, 0x00, 0x01, 0xff,
			16, 0, 0x10, 0xef, 0, 0, enc, 0x00}
		out := []byte{0x04, 0x01, 0, 0, 0, 0, 0x01, 0x00}
		binary.BigEndian.PutUint16(out[2:4], uint16(8+len(payload)))
		_, _ = c.Write(append(out, payload...))
	})
}

func TestPreloginReadsTheServersEncryptionAnswer(t *testing.T) {
	ctx := context.Background()
	for enc, want := range map[byte]string{0x00: tdsEncryptOff, 0x02: tdsEncryptNotSup, 0x03: tdsEncryptReq} {
		got, err := msPrelogin(ctx, preloginServer(t, enc))
		if err != nil || got != want {
			t.Errorf("ENCRYPTION %#x: %q %v, want %q", enc, got, err, want)
		}
	}
	// TDS 8 strict: TLS before any TDS message, so the plaintext PRELOGIN gets no TDS reply.
	strict := httptest.NewTLSServer(http.NotFoundHandler())
	defer strict.Close()
	if got, err := msPrelogin(ctx, strict.Listener.Addr().String()); err != nil || got != tdsEncryptStrict {
		t.Errorf("TLS-first server: %q %v", got, err)
	}
	// Something that is neither TDS nor TLS is an error, never a verdict.
	junk := listen(t, func(c net.Conn) {
		_, _ = c.Read(make([]byte, 64))
		_, _ = c.Write([]byte("SSH-2.0-OpenSSH_9.6\r\n"))
		c.Close()
	})
	if got, err := msPrelogin(ctx, junk); err == nil {
		t.Errorf("non-TDS service gave %q", got)
	}
}

func TestPreloginPacketIsWellFormed(t *testing.T) {
	p := preloginPacket()
	if p[0] != 0x12 || int(binary.BigEndian.Uint16(p[2:4])) != len(p) {
		t.Fatalf("header: % x", p[:8])
	}
	if got, err := preloginEncryption(p[8:]); err != nil || got != tdsEncryptOff {
		t.Fatalf("our own packet offers %q %v, want off", got, err)
	}
	for _, bad := range [][]byte{{}, {0xff}, {0x01, 0x00, 0x50, 0x00, 0x01, 0xff}, {0x01, 0x00}} {
		if _, err := preloginEncryption(bad); err == nil {
			t.Errorf("% x accepted", bad)
		}
	}
}

func msRule(id string) Rule {
	for _, r := range RulesFor(MSSQL) {
		if r.ID == id {
			return r
		}
	}
	panic(id)
}

func bp(b bool) *bool { return &b }

// labMSSQL is what the collector reads from a default SQL Server 2022 container plus the lab's extra logins.
func labMSSQL() *Facts {
	return &Facts{Engine: MSSQL, Version: "16.0.4335.5 (Developer Edition (64-bit))", Encrypted: true, Settings: map[string]string{
		"encryption": "off", "isintegratedsecurityonly": "0", "xp_cmdshell": "1", "ad hoc distributed queries": "0",
		"ole automation procedures": "1", "cross db ownership chaining": "0", "external scripts enabled": "0",
		"scan for startup procs": "0", "remote admin connections": "0", "clr enabled": "0", "clr strict security": "1"},
		Accounts: []Account{
			{Name: "sa", AuthPlugin: "SQL_LOGIN", BuiltinAdmin: true, Super: true, NoPassword: bp(false), SameAsName: bp(false)},
			{Name: "##MS_PolicyEventProcessingLogin##", AuthPlugin: "SQL_LOGIN", Locked: true, NoPassword: bp(false), SameAsName: bp(false)},
			{Name: "ops", AuthPlugin: "SQL_LOGIN", Super: true, NoPassword: bp(false), SameAsName: bp(false)},
			{Name: "legacy", AuthPlugin: "SQL_LOGIN", PolicyOff: true, NoPassword: bp(true), SameAsName: bp(false)},
			{Name: "test", AuthPlugin: "SQL_LOGIN", PolicyOff: true, NoPassword: bp(false), SameAsName: bp(true)},
			{Name: "old", AuthPlugin: "SQL_LOGIN", PolicyOff: true, Locked: true, NoPassword: bp(true), SameAsName: bp(false)}, // disabled: ignored
			{Name: `BUILTIN\Administrators`, AuthPlugin: "WINDOWS_GROUP", Super: true},
			{Name: `NT AUTHORITY\NETWORK SERVICE`, AuthPlugin: "WINDOWS_LOGIN", Super: true},
		}}
}

func TestMSSQLRulesOnTheLabShape(t *testing.T) {
	r := results(labMSSQL())
	if len(r) != 8 {
		t.Fatalf("%d rules", len(r))
	}
	for id, res := range r {
		if res.Status != verdict.Fail {
			t.Errorf("%s: %+v", id, res)
		}
	}
	for id, want := range map[string]string{
		"MS-003": "legacy, test", "MS-005": "ole automation procedures", "MS-007": `sa, ops, BUILTIN\Administrators`,
		"MS-008": "legacy (blank), test (same as the name)",
	} {
		if !strings.Contains(r[id].Evidence, want) {
			t.Errorf("%s evidence %q, want %q", id, r[id].Evidence, want)
		}
	}
	if strings.Contains(r["MS-007"].Evidence, "NETWORK SERVICE") || strings.Contains(r["MS-003"].Evidence, "old") {
		t.Errorf("service accounts and disabled logins must not count: %q %q", r["MS-007"].Evidence, r["MS-003"].Evidence)
	}
}

func TestMSSQLRulesPass(t *testing.T) {
	f := &Facts{Engine: MSSQL, Settings: map[string]string{"encryption": "required", "isintegratedsecurityonly": "1", "xp_cmdshell": "0",
		"ad hoc distributed queries": "0", "clr enabled": "1", "clr strict security": "1"},
		Accounts: []Account{
			{Name: "renamed_sa", AuthPlugin: "SQL_LOGIN", BuiltinAdmin: true, Super: true, Locked: true, NoPassword: bp(false), SameAsName: bp(false)},
			{Name: `CORP\dba`, AuthPlugin: "WINDOWS_LOGIN", Super: true},
			{Name: `NT SERVICE\MSSQLSERVER`, AuthPlugin: "WINDOWS_LOGIN", Super: true},
		}}
	for id, res := range results(f) {
		if res.Status != verdict.Pass {
			t.Errorf("%s: %+v", id, res)
		}
	}
	if got := msRule("MS-001").Eval(&Facts{Settings: map[string]string{"encryption": "strict"}}).Status; got != verdict.Pass {
		t.Errorf("strict encryption: %s", got)
	}
	if got := msRule("MS-005").Eval(&Facts{Settings: map[string]string{"ad hoc distributed queries": "0", "clr enabled": "1", "clr strict security": "0"}}); got.Status != verdict.Fail {
		t.Errorf("CLR without strict security: %+v", got)
	}
	if got := msRule("MS-002").Eval(&Facts{Accounts: []Account{{Name: "dbadmin", BuiltinAdmin: true}}}); got.Status != verdict.Fail || !strings.Contains(got.Evidence, `renamed to "dbadmin"`) {
		t.Errorf("enabled renamed sa: %+v", got)
	}
}

func TestMSSQLMissingPrivilegesAreUnknown(t *testing.T) {
	// A login without VIEW ANY DEFINITION sees only itself and sa: no account rule may judge that partial list.
	partial := labMSSQL()
	partial.Errors = []string{"logins: the audit login lacks VIEW ANY DEFINITION, so it sees only some logins"}
	r := results(partial)
	for _, id := range []string{"MS-002", "MS-003", "MS-007", "MS-008"} {
		if r[id].Status != verdict.Unknown {
			t.Errorf("%s: %+v", id, r[id])
		}
	}
	// VIEW ANY DEFINITION but no CONTROL SERVER: only the password comparison is unknown.
	noHash := labMSSQL()
	noHash.Errors = []string{"passwords: comparing password hashes needs CONTROL SERVER"}
	r = results(noHash)
	if r["MS-008"].Status != verdict.Unknown || r["MS-003"].Status != verdict.Fail || r["MS-007"].Status != verdict.Fail {
		t.Errorf("no CONTROL SERVER: %+v", r)
	}
	empty := &Facts{Engine: MSSQL, Settings: map[string]string{}}
	for id, res := range results(empty) {
		if res.Status == verdict.Pass {
			t.Errorf("%s passed on no facts: %+v", id, res)
		}
	}
}
