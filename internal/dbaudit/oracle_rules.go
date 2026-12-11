package dbaudit

import (
	"fmt"
	"strconv"
	"strings"

	"babylon/internal/verdict"
)

// Oracle rules register from their own file, like SQL Server's, so the shared rule table is not edited.
func init() { Rules = append(Rules, oracleRules...) }

var oracleRules = []Rule{
	{ID: "OR-001", Engine: Oracle, Title: "Oracle does not require network encryption", Severity: "medium",
		Synopsis: "The server accepts clients that refuse native network encryption, so their sessions, including query results, cross the network in cleartext.", Eval: orEncryption},
	{ID: "OR-002", Engine: Oracle, Title: "Oracle accounts with default passwords", Severity: "high",
		Synopsis: "Open accounts still use a password Oracle documents as a default (DBA_USERS_WITH_DEFPWD), such as SCOTT/TIGER.", Eval: orDefaultPasswords},
	{ID: "OR-003", Engine: Oracle, Title: "PUBLIC can execute network and file packages", Severity: "medium",
		Synopsis: "Every user may run packages such as UTL_FILE, UTL_TCP and UTL_HTTP, which read and write server files or open network connections from the database.", Eval: orPublicExecute},
	{ID: "OR-004", Engine: Oracle, Title: "The DEFAULT profile has a weak password policy", Severity: "medium",
		Synopsis: "The DEFAULT profile never locks an account after failed logins, or sets no password complexity function.", Eval: orProfile},
	{ID: "OR-005", Engine: Oracle, Title: "More DBA grantees than necessary", Severity: "medium",
		Synopsis: "Several open accounts besides Oracle's own hold the DBA role.", Eval: orDBAs},
	{ID: "OR-006", Engine: Oracle, Title: "No unified audit policy is enabled", Severity: "low",
		Synopsis: "No unified auditing policy is enabled, so logons, privilege use and schema changes are not recorded.", Eval: orAudit},
	{ID: "OR-007", Engine: Oracle, Title: "Oracle trusts remote operating-system authentication", Severity: "high",
		Synopsis: "remote_os_authent or remote_os_roles is TRUE, so a client machine's claim about its OS user is accepted as a database identity.", Eval: orRemoteOS},
}

func orEncryption(f *Facts) verdict.Result {
	switch v, _ := f.Setting("network_encryption"); v {
	case orEncRequired:
		return pass("a client that rejects encryption is refused (ORA-12660)")
	case orEncOptional:
		return fail("a client that rejects encryption is let through to authentication",
			"Set SQLNET.ENCRYPTION_SERVER = REQUIRED and SQLNET.CRYPTO_CHECKSUM_SERVER = REQUIRED in the server's sqlnet.ora (or require TCPS).")
	}
	return unknown("the encryption probe did not record an answer")
}

// orRead reports whether the collector read a view in full (an empty result then means "none").
func orRead(f *Facts, what string) bool {
	_, ok := f.Setting("read." + what)
	return ok && !lacks(f, what)
}

func orDefaultPasswords(f *Facts) verdict.Result {
	if !orRead(f, "defpwd") {
		return unknown("the audit user cannot read DBA_USERS_WITH_DEFPWD (grant SELECT on SYS.DBA_USERS_WITH_DEFPWD)")
	}
	var open []string
	for _, a := range f.Accounts {
		if a.DefaultPassword && !a.Locked {
			open = append(open, a.Name)
		}
	}
	if len(open) == 0 {
		return pass("no open account uses a default password")
	}
	return fail("open with a default password: "+strings.Join(open, ", "), "Change the passwords, or lock and expire the accounts (sample schemas such as SCOTT should be dropped).")
}

func orPublicExecute(f *Facts) verdict.Result {
	v, ok := f.Setting("public_execute")
	if !ok {
		return unknown("the audit user cannot read DBA_TAB_PRIVS (needs SELECT_CATALOG_ROLE)")
	}
	if v == "" {
		return pass("PUBLIC has EXECUTE on none of " + strings.Join(orPublicPackages, ", "))
	}
	return fail("PUBLIC has EXECUTE on "+strings.ReplaceAll(v, ",", ", "), "REVOKE EXECUTE ON <package> FROM PUBLIC for each, and grant it only to the schemas that need it (test applications first).")
}

func orProfile(f *Facts) verdict.Result {
	attempts, ok1 := f.Setting("profile.failed_login_attempts")
	verify, ok2 := f.Setting("profile.password_verify_function")
	if !ok1 || !ok2 {
		return unknown("the audit user cannot read DBA_PROFILES (needs SELECT_CATALOG_ROLE)")
	}
	var weak []string
	if n, err := strconv.Atoi(attempts); err != nil || n > 10 { // UNLIMITED, DEFAULT or a high number
		weak = append(weak, "FAILED_LOGIN_ATTEMPTS "+attempts)
	}
	if strings.EqualFold(verify, "NULL") || verify == "" {
		weak = append(weak, "PASSWORD_VERIFY_FUNCTION NULL")
	}
	if len(weak) == 0 {
		return pass(fmt.Sprintf("FAILED_LOGIN_ATTEMPTS %s, PASSWORD_VERIFY_FUNCTION %s", attempts, verify))
	}
	return fail("DEFAULT profile: "+strings.Join(weak, ", "), "ALTER PROFILE DEFAULT LIMIT FAILED_LOGIN_ATTEMPTS 5 PASSWORD_VERIFY_FUNCTION ora12c_strong_verify_function (or your own).")
}

func orDBAs(f *Facts) verdict.Result {
	if !orRead(f, "dba") {
		return unknown("the audit user cannot read DBA_ROLE_PRIVS (needs SELECT_CATALOG_ROLE)")
	}
	var dbas []string
	sys := false
	for _, a := range f.Accounts {
		if !a.Super {
			continue
		}
		if a.Name == "SYS" {
			sys = true
		}
		if !a.BuiltinAdmin && !a.Locked {
			dbas = append(dbas, a.Name)
		}
	}
	if !sys { // SYS always holds DBA: a list without it was not really read
		return unknown("the DBA grantee list does not include SYS, so it is incomplete")
	}
	if len(dbas) <= 1 {
		return pass(fmt.Sprintf("%d open DBA grantee(s) besides Oracle-maintained accounts", len(dbas)))
	}
	return fail("DBA grantees: "+strings.Join(dbas, ", "), "Keep one administrative account with DBA; give others the specific privileges they need.")
}

func orAudit(f *Facts) verdict.Result {
	v, ok := f.Setting("unified_audit_policies")
	if !ok {
		return unknown("the audit user cannot read AUDIT_UNIFIED_ENABLED_POLICIES (grant AUDIT_VIEWER)")
	}
	if v != "0" {
		return pass(v + " unified audit polic(ies) enabled")
	}
	trail, _ := f.Setting("param.audit_trail")
	return fail("no unified audit policy enabled (audit_trail "+trail+")", "Enable at least logon and privilege-use auditing, for example AUDIT POLICY ORA_LOGON_FAILURES; AUDIT POLICY ORA_SECURECONFIG;.")
}

func orRemoteOS(f *Facts) verdict.Result {
	if !orRead(f, "parameters") {
		return unknown("the audit user cannot read V$PARAMETER (needs SELECT_CATALOG_ROLE)")
	}
	var on []string
	for _, n := range []string{"remote_os_authent", "remote_os_roles"} {
		if v, _ := f.Setting("param." + n); strings.EqualFold(v, "TRUE") {
			on = append(on, n+" = TRUE")
		}
	}
	if len(on) > 0 {
		return fail(strings.Join(on, ", "), "Set them to FALSE (ALTER SYSTEM SET ... SCOPE=SPFILE and restart).")
	}
	if _, ok := f.Setting("param.remote_os_authent"); !ok {
		return pass("remote_os_authent does not exist in this release; remote_os_roles is not TRUE")
	}
	return pass("remote_os_authent and remote_os_roles are not TRUE")
}
