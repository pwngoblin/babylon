package dbaudit

import (
	"fmt"
	"strings"

	"babylon/internal/verdict"
)

// SQL Server rules live in their own file and register here, so new engines do not edit the shared rule table.
func init() { Rules = append(Rules, mssqlRules...) }

var mssqlRules = []Rule{
	{ID: "MS-001", Engine: MSSQL, Title: "SQL Server does not force encryption", Severity: "medium",
		Synopsis: "Force Encryption is off, so only the login is encrypted and clients that do not ask for TLS send queries and results in cleartext.", Eval: msForceEncryption},
	{ID: "MS-002", Engine: MSSQL, Title: "The built-in sa login is enabled", Severity: "medium",
		Synopsis: "The sa login (principal_id 1) is enabled: a well-known, always-sysadmin account that password guessing targets first.", Eval: msSA},
	{ID: "MS-003", Engine: MSSQL, Title: "SQL logins without the password policy", Severity: "medium",
		Synopsis: "CHECK_POLICY is off for some enabled SQL logins, so they have no complexity rules and no lockout after failed attempts.", Eval: msPolicy},
	{ID: "MS-004", Engine: MSSQL, Title: "xp_cmdshell is enabled", Severity: "high",
		Synopsis: "xp_cmdshell runs operating-system commands as the SQL Server service account, which turns any sysadmin-level injection into code execution on the host.", Eval: msCmdShell},
	{ID: "MS-005", Engine: MSSQL, Title: "SQL Server attack-surface features are enabled", Severity: "medium",
		Synopsis: "Features that reach outside the database engine (ad hoc distributed queries, OLE automation, external scripts, startup procedures, ownership chaining, remote DAC, or CLR without strict security) are on.", Eval: msSurface},
	{ID: "MS-006", Engine: MSSQL, Title: "SQL Server accepts SQL Server authentication (mixed mode)", Severity: "low",
		Synopsis: "Mixed-mode authentication allows SQL logins, whose passwords are managed by SQL Server rather than the directory.", Eval: msMixedMode},
	{ID: "MS-007", Engine: MSSQL, Title: "More sysadmin members than necessary", Severity: "medium",
		Synopsis: "Several enabled logins or groups are members of the sysadmin server role.", Eval: msSysadmins},
	{ID: "MS-008", Engine: MSSQL, Title: "SQL logins with a blank password or the login name as password", Severity: "high",
		Synopsis: "Some enabled SQL logins have an empty password, or a password equal to the login name.", Eval: msWeakPasswords},
}

func msForceEncryption(f *Facts) verdict.Result {
	switch v, _ := f.Setting("encryption"); v {
	case tdsEncryptReq, tdsEncryptStrict:
		return pass("pre-login: encryption " + v)
	case tdsEncryptOff:
		return fail("pre-login: the server answered ENCRYPT_OFF to a client that did not ask for encryption",
			"Turn on Force Encryption (SQL Server Configuration Manager, or network.forceencryption = 1 in mssql.conf on Linux) with a trusted certificate.")
	case tdsEncryptNotSup:
		return fail("pre-login: the server does not support encryption", "Install a certificate and turn on Force Encryption.")
	case "":
		return unknown("the pre-login encryption answer was not recorded")
	default:
		return unknown("unexpected pre-login encryption answer: " + v)
	}
}

func msSA(f *Facts) verdict.Result {
	if lacks(f, "logins") {
		return unknown("the audit login cannot list SQL logins (needs VIEW ANY DEFINITION)")
	}
	for _, a := range f.Accounts {
		if !a.BuiltinAdmin {
			continue
		}
		if a.Locked {
			return pass(fmt.Sprintf("the built-in sa login (named %q) is disabled", a.Name))
		}
		ev := "the built-in sa login is enabled"
		if a.Name != "sa" {
			ev += fmt.Sprintf(" (renamed to %q)", a.Name)
		}
		return fail(ev, "Disable it (ALTER LOGIN [sa] DISABLE) and administer through named logins; rename it as well.")
	}
	return unknown("the built-in sa login is not visible to the audit login")
}

// msLoginsKnown reports whether the login list was read: the built-in sa login always exists and is always a
// sysadmin, so a list without it was not collected (or not visible), and no account rule may pass on it.
func msLoginsKnown(f *Facts) bool {
	if lacks(f, "logins") {
		return false
	}
	for _, a := range f.Accounts {
		if a.BuiltinAdmin {
			return true
		}
	}
	return false
}

// msUserLogins are the enabled SQL logins other than the internal ##...## certificate logins.
func msUserLogins(f *Facts) []Account {
	var out []Account
	for _, a := range f.Accounts {
		if a.AuthPlugin == "SQL_LOGIN" && !a.Locked && !strings.HasPrefix(a.Name, "##") {
			out = append(out, a)
		}
	}
	return out
}

func msPolicy(f *Facts) verdict.Result {
	if !msLoginsKnown(f) {
		return unknown("the audit login cannot list SQL logins (needs VIEW ANY DEFINITION)")
	}
	var off []string
	for _, a := range msUserLogins(f) {
		if a.PolicyOff {
			off = append(off, a.Name)
		}
	}
	if len(off) == 0 {
		return pass("CHECK_POLICY is on for every enabled SQL login")
	}
	return fail("CHECK_POLICY = OFF: "+strings.Join(off, ", "), "ALTER LOGIN [name] WITH CHECK_POLICY = ON for each, or replace them with Windows or Entra logins.")
}

func msConfig(f *Facts, name string) (bool, bool) {
	v, ok := f.Setting(name)
	return ok && v == "1", ok
}

func msCmdShell(f *Facts) verdict.Result {
	on, ok := msConfig(f, "xp_cmdshell")
	if !ok {
		return unknown("sys.configurations could not be read")
	}
	if on {
		return fail("xp_cmdshell = 1", "EXEC sp_configure 'xp_cmdshell', 0; RECONFIGURE; (run by an administrator, not by Babylon).")
	}
	return pass("xp_cmdshell = 0")
}

func msSurface(f *Facts) verdict.Result {
	if _, ok := f.Setting("ad hoc distributed queries"); !ok {
		return unknown("sys.configurations could not be read")
	}
	var on []string
	for _, n := range []string{"ad hoc distributed queries", "ole automation procedures", "external scripts enabled", "scan for startup procs", "cross db ownership chaining", "remote admin connections"} {
		if v, _ := msConfig(f, n); v {
			on = append(on, n)
		}
	}
	if clr, _ := msConfig(f, "clr enabled"); clr {
		if strict, ok := msConfig(f, "clr strict security"); ok && !strict {
			on = append(on, "clr enabled without clr strict security")
		}
	}
	if len(on) == 0 {
		return pass("none of the checked features is enabled")
	}
	return fail(strings.Join(on, ", ")+" = 1", "Turn off with sp_configure what no application needs (remote admin connections only matters on clusters).")
}

func msMixedMode(f *Facts) verdict.Result {
	v, ok := f.Setting("isintegratedsecurityonly")
	if !ok {
		return unknown("SERVERPROPERTY('IsIntegratedSecurityOnly') was not returned")
	}
	if v == "1" {
		return pass("Windows authentication only")
	}
	return fail("IsIntegratedSecurityOnly = 0 (SQL Server and Windows authentication)", "Use Windows authentication only where clients allow it (on Linux this needs Active Directory integration).")
}

// msServiceAccount reports the built-in service principals SQL Server puts in sysadmin itself.
func msServiceAccount(name string) bool {
	u := strings.ToUpper(name)
	return strings.HasPrefix(u, `NT SERVICE\`) || strings.HasPrefix(u, `NT AUTHORITY\`) || strings.HasPrefix(name, "##")
}

func msSysadmins(f *Facts) verdict.Result {
	if !msLoginsKnown(f) || lacks(f, "sysadmins") {
		return unknown("the audit login cannot list sysadmin members (needs VIEW ANY DEFINITION)")
	}
	var admins []string
	for _, a := range f.Accounts {
		if a.Super && !a.Locked && !msServiceAccount(a.Name) {
			admins = append(admins, a.Name)
		}
	}
	if len(admins) <= 1 {
		return pass(fmt.Sprintf("%d enabled sysadmin member(s) besides service accounts", len(admins)))
	}
	return fail("sysadmin members: "+strings.Join(admins, ", "), "Keep one break-glass administrator; grant applications and operators narrower server or database roles. Remove BUILTIN\\Administrators if present.")
}

func msWeakPasswords(f *Facts) verdict.Result {
	if !msLoginsKnown(f) || lacks(f, "passwords") {
		return unknown("comparing password hashes needs an audit login with CONTROL SERVER (optional; the other rules do not need it)")
	}
	var weak []string
	for _, a := range msUserLogins(f) {
		switch {
		case a.NoPassword != nil && *a.NoPassword:
			weak = append(weak, a.Name+" (blank)")
		case a.SameAsName != nil && *a.SameAsName:
			weak = append(weak, a.Name+" (same as the name)")
		}
	}
	if len(weak) == 0 {
		return pass("no enabled SQL login has a blank password or its name as password")
	}
	return fail(strings.Join(weak, ", "), "Set strong passwords (and CHECK_POLICY = ON), or disable the logins.")
}
