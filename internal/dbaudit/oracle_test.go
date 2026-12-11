package dbaudit

import (
	"errors"
	"strings"
	"testing"

	"babylon/internal/verdict"
)

// labOracle is what the collector read from a fresh Oracle 23 Free plus the lab's extra users.
func labOracle() *Facts {
	return &Facts{Engine: Oracle, Version: "Oracle AI Database 26ai Free Release 23.26.4.0.0", Encrypted: true, Settings: map[string]string{
		"read.parameters": "ok", "read.defpwd": "ok", "read.dba": "ok", "read.grants": "ok", "read.profile": "ok",
		"network_encryption": orEncOptional, "public_execute": "UTL_TCP,UTL_HTTP,UTL_FILE", "unified_audit_policies": "0",
		"param.audit_trail": "NONE", "param.remote_os_roles": "FALSE", "param.os_roles": "FALSE",
		"profile.failed_login_attempts": "UNLIMITED", "profile.password_verify_function": "NULL"},
		Accounts: []Account{
			{Name: "SYS", Super: true, BuiltinAdmin: true},
			{Name: "SYSTEM", Super: true, BuiltinAdmin: true},
			{Name: "GGSHAREDCAP", Super: true, BuiltinAdmin: true, Locked: true},
			{Name: "OPS", Super: true},
			{Name: "OPS2", Super: true},
			{Name: "OLDDBA", Super: true, Locked: true}, // locked: not counted
			{Name: "SCOTT", DefaultPassword: true},
			{Name: "HR", DefaultPassword: true, Locked: true}, // locked: not counted
		}}
}

func TestOracleRulesOnTheLabShape(t *testing.T) {
	r := results(labOracle())
	want := map[string]verdict.Status{"OR-001": verdict.Fail, "OR-002": verdict.Fail, "OR-003": verdict.Fail, "OR-004": verdict.Fail,
		"OR-005": verdict.Fail, "OR-006": verdict.Fail, "OR-007": verdict.Pass}
	if len(r) != len(want) {
		t.Fatalf("%d rules", len(r))
	}
	for id, w := range want {
		if r[id].Status != w {
			t.Errorf("%s: %+v, want %s", id, r[id], w)
		}
	}
	for id, ev := range map[string]string{"OR-002": "SCOTT", "OR-003": "UTL_TCP, UTL_HTTP, UTL_FILE", "OR-004": "FAILED_LOGIN_ATTEMPTS UNLIMITED, PASSWORD_VERIFY_FUNCTION NULL", "OR-005": "OPS, OPS2"} {
		if !strings.Contains(r[id].Evidence, ev) {
			t.Errorf("%s evidence %q, want %q", id, r[id].Evidence, ev)
		}
	}
	for _, bad := range []string{"HR", "OLDDBA", "SYSTEM"} {
		if strings.Contains(r["OR-002"].Evidence+r["OR-005"].Evidence, bad) {
			t.Errorf("%s must not count", bad)
		}
	}
	if !strings.Contains(r["OR-007"].Evidence, "does not exist in this release") {
		t.Errorf("OR-007 on 23ai: %q", r["OR-007"].Evidence)
	}
}

func TestOracleRulesPass(t *testing.T) {
	f := &Facts{Engine: Oracle, Settings: map[string]string{
		"read.parameters": "ok", "read.defpwd": "ok", "read.dba": "ok",
		"network_encryption": orEncRequired, "public_execute": "", "unified_audit_policies": "3",
		"param.remote_os_authent": "FALSE", "param.remote_os_roles": "FALSE",
		"profile.failed_login_attempts": "5", "profile.password_verify_function": "ORA12C_STRONG_VERIFY_FUNCTION"},
		Accounts: []Account{{Name: "SYS", Super: true, BuiltinAdmin: true}, {Name: "DBADMIN", Super: true}}}
	for id, res := range results(f) {
		if res.Status != verdict.Pass {
			t.Errorf("%s: %+v", id, res)
		}
	}
	f.Settings["param.remote_os_authent"] = "TRUE"
	if got := results(f)["OR-007"]; got.Status != verdict.Fail {
		t.Errorf("remote_os_authent TRUE: %+v", got)
	}
}

func TestOracleMissingPrivilegesAreUnknown(t *testing.T) {
	f := labOracle()
	f.Errors = []string{"defpwd: ORA-00942", "dba: ORA-00942", "parameters: ORA-00942"}
	delete(f.Settings, "public_execute")
	delete(f.Settings, "unified_audit_policies")
	r := results(f)
	for _, id := range []string{"OR-002", "OR-003", "OR-005", "OR-006", "OR-007"} {
		if r[id].Status != verdict.Unknown {
			t.Errorf("%s: %+v", id, r[id])
		}
	}
	for id, res := range results(&Facts{Engine: Oracle, Settings: map[string]string{}}) {
		if res.Status == verdict.Pass {
			t.Errorf("%s passed on no facts: %+v", id, res)
		}
	}
}

func TestOracleSessionBanner(t *testing.T) {
	for banner, want := range map[string]bool{
		"TCP/IP NT Protocol Adapter for Linux | Encryption service for Linux | AES256 Encryption service adapter for Linux": true,
		"TCP/IP NT Protocol Adapter for Linux | Encryption service for Linux | Crypto-checksumming service for Linux":       false,
		"Encryption service for Linux | 3DES168 Encryption service adapter for Linux":                                       true,
	} {
		if got := orAdapterRe.MatchString(banner); got != want {
			t.Errorf("%q: %v", banner, got)
		}
	}
}

func TestOraCode(t *testing.T) {
	for msg, n := range map[string]int{
		"advanced negotiation error: during receive service header: network excpetion: ora-12660": 12660, // go-ora's real text
		"ORA-01017: invalid credential or not authorized; logon denied":                           1017,
	} {
		if !oraCode(errors.New(msg), n) {
			t.Errorf("%q not recognised as ORA-%05d", msg, n)
		}
	}
	if oraCode(errors.New("ORA-12660"), 1266) || oraCode(nil, 1017) {
		t.Error("false match")
	}
}
