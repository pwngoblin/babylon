package dbaudit

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"

	"babylon/internal/verdict"
)

// Live checks against the ground-truth lab (babylon lab up): PostgreSQL 11 on
// 5432 (postgres/lab), MariaDB 10.5 on 3306 (root/lab), MongoDB 8.0 with access
// control and TLS on 27018 (users in deploy/lab/mongo/users.js), MongoDB 4.4
// without either on 27017, SQL Server 2022 on 1433 (deploy/lab/mssql/setup.sql) and
// Oracle 23 Free on 1521 (deploy/lab/oracledb/setup.sh).
// Skipped when the lab is not running.
func labUp(t *testing.T, addr string) (string, int) {
	t.Helper()
	c, err := net.DialTimeout("tcp", addr, time.Second)
	if err != nil {
		t.Skipf("%s not reachable: start the lab with `babylon lab up` (Oracle and SQL Server: add "+
			"`docker compose -p babylon-lab -f deploy/lab/docker-compose.yml --profile audit up -d`)", addr)
	}
	c.Close()
	h, p, _ := net.SplitHostPort(addr)
	port, _ := net.LookupPort("tcp", p)
	return h, port
}

func results(f *Facts) map[string]verdict.Result {
	out := map[string]verdict.Result{}
	for _, r := range RulesFor(f.Engine) {
		out[r.ID] = r.Eval(f)
	}
	return out
}

func TestLivePostgres(t *testing.T) {
	if testing.Short() {
		t.Skip("live lab test")
	}
	host, port := labUp(t, "127.0.0.1:5432")
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	f, err := Collect(ctx, Postgres, host, port, Creds{User: "postgres", Password: "lab", AllowPlaintext: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("version %s encrypted=%v settings=%v hba=%d accounts=%d errors=%v", f.Version, f.Encrypted, f.Settings, len(f.HBA), len(f.Accounts), f.Errors)
	if !strings.HasPrefix(f.Version, "11") || f.Encrypted || !f.HBAKnown || len(f.Accounts) == 0 {
		t.Fatalf("collection incomplete: %+v", f)
	}
	r := results(f)
	for id, res := range r {
		t.Logf("%s %s %s", id, res.Status, firstLine(res.Evidence+res.Reason))
	}
	if r["PG-001"].Status != verdict.Fail { // the lab server has TLS off
		t.Errorf("PG-001: %+v", r["PG-001"])
	}
	if r["PG-002"].Status != verdict.Fail { // PostgreSQL 11 defaults to md5
		t.Errorf("PG-002: %+v", r["PG-002"])
	}
	if r["PG-008"].Status != verdict.Fail { // the official image trusts local connections
		t.Errorf("PG-008: %+v", r["PG-008"])
	}
	if r["PG-004"].Status != verdict.Fail { // host all all all md5
		t.Errorf("PG-004: %+v", r["PG-004"])
	}
	if _, err := Collect(ctx, Postgres, host, port, Creds{User: "postgres", Password: "wrong", AllowPlaintext: true}); err == nil {
		t.Error("bad password accepted")
	} else if strings.Contains(err.Error(), "wrong") {
		t.Errorf("error leaks the password: %v", err)
	}
}

func TestLiveMariaDB(t *testing.T) {
	if testing.Short() {
		t.Skip("live lab test")
	}
	host, port := labUp(t, "127.0.0.1:3306")
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	f, err := Collect(ctx, MySQL, host, port, Creds{User: "root", Password: "lab", AllowPlaintext: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("version %s encrypted=%v accounts=%d errors=%v", f.Version, f.Encrypted, len(f.Accounts), f.Errors)
	if !f.IsMariaDB() || f.Encrypted || len(f.Accounts) == 0 {
		t.Fatalf("collection incomplete: %+v", f)
	}
	r := results(f)
	for id, res := range r {
		t.Logf("%s %s %s", id, res.Status, firstLine(res.Evidence+res.Reason))
	}
	if r["MY-001"].Status != verdict.Fail { // have_ssl is DISABLED
		t.Errorf("MY-001: %+v", r["MY-001"])
	}
	if r["MY-004"].Status != verdict.Fail { // the image creates root@'%'
		t.Errorf("MY-004: %+v", r["MY-004"])
	}
	if _, err := Collect(ctx, MySQL, host, port, Creds{User: "root", Password: "lab"}); err == nil || !strings.Contains(err.Error(), "refused to send credentials unencrypted") {
		t.Errorf("plaintext must be refused by default: %v", err)
	}
}

func TestLiveMongoDB(t *testing.T) {
	if testing.Short() {
		t.Skip("live lab test")
	}
	host, port := labUp(t, "127.0.0.1:27018")
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	f, err := Collect(ctx, MongoDB, host, port, Creds{User: "audit", Password: "lab"})
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("version %s encrypted=%v settings=%v accounts=%+v errors=%v", f.Version, f.Encrypted, f.Settings, f.Accounts, f.Errors)
	if !strings.HasPrefix(f.Version, "8.") || !f.Encrypted || len(f.Accounts) != 5 || len(f.Errors) != 0 {
		t.Fatalf("collection incomplete: %+v", f)
	}
	r := results(f)
	for id, res := range r {
		t.Logf("%s %s %s", id, res.Status, firstLine(res.Evidence+res.Reason))
	}
	want := map[string]verdict.Status{
		"MG-001": verdict.Pass, // --auth via MONGO_INITDB_ROOT_USERNAME
		"MG-002": verdict.Pass, // requireTLS
		"MG-003": verdict.Fail, // --bind_ip_all
		"MG-004": verdict.Fail, // admin (root) and ops (userAdminAnyDatabase); app is dbOwner of shop only
		"MG-005": verdict.Fail, // JavaScript left at its default
	}
	for id, w := range want {
		if r[id].Status != w {
			t.Errorf("%s: %+v, want %s", id, r[id], w)
		}
	}
	if !strings.Contains(r["MG-004"].Evidence, "admin@admin") || !strings.Contains(r["MG-004"].Evidence, "ops@admin") || strings.Contains(r["MG-004"].Evidence, "app@shop") {
		t.Errorf("MG-004 evidence: %s", r["MG-004"].Evidence)
	}

	// An account that can log in but read nothing about the server: everything but TLS is unknown, never pass.
	weak, err := Collect(ctx, MongoDB, host, port, Creds{User: "weak", Password: "lab"})
	if err != nil {
		t.Fatal(err)
	}
	for id, res := range results(weak) {
		if w := verdict.Unknown; id == "MG-002" {
			w = verdict.Pass
			if res.Status != w {
				t.Errorf("weak %s: %+v", id, res)
			}
		} else if res.Status != w {
			t.Errorf("weak %s: %+v, want unknown", id, res)
		}
	}

	if _, err := Collect(ctx, MongoDB, host, port, Creds{User: "audit", Password: "wrong-pw-123"}); err == nil {
		t.Error("bad password accepted")
	} else if strings.Contains(err.Error(), "wrong-pw-123") {
		t.Errorf("error leaks the password: %v", err)
	}
}

func TestLiveMongoDBWithoutAuthOrTLS(t *testing.T) {
	if testing.Short() {
		t.Skip("live lab test")
	}
	host, port := labUp(t, "127.0.0.1:27017")
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	start := time.Now()
	if _, err := Collect(ctx, MongoDB, host, port, Creds{User: "audit", Password: "lab"}); err == nil || !strings.Contains(err.Error(), "refused to send credentials unencrypted") {
		t.Fatalf("plaintext must be refused by default: %v", err)
	}
	t.Logf("TLS refusal detected in %v", time.Since(start).Round(time.Millisecond))
	// Without credentials (the server has none) the audit reads everything over plaintext once allowed.
	f, err := Collect(ctx, MongoDB, host, port, Creds{AllowPlaintext: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("version %s encrypted=%v settings=%v errors=%v", f.Version, f.Encrypted, f.Settings, f.Errors)
	r := results(f)
	for _, id := range []string{"MG-001", "MG-002", "MG-003", "MG-005"} {
		if r[id].Status != verdict.Fail {
			t.Errorf("%s: %+v", id, r[id])
		}
	}
	if !strings.HasPrefix(f.Version, "4.4") || f.Encrypted {
		t.Errorf("facts: %+v", f)
	}
}

func TestLiveSQLServer(t *testing.T) {
	if testing.Short() {
		t.Skip("live lab test")
	}
	host, port := labUp(t, "127.0.0.1:1433")
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	collect := func(user string) *Facts {
		t.Helper()
		f, err := Collect(ctx, MSSQL, host, port, Creds{User: user, Password: "Lab-Passw0rd!"})
		if err != nil {
			t.Fatalf("%s: %v", user, err)
		}
		return f
	}
	want := func(who string, r map[string]verdict.Result, w map[string]verdict.Status) {
		t.Helper()
		for id, st := range w {
			if r[id].Status != st {
				t.Errorf("%s %s: %+v, want %s", who, id, r[id], st)
			}
		}
	}

	f := collect("audit")
	t.Logf("version %s encrypted=%v settings=%v errors=%v", f.Version, f.Encrypted, f.Settings, f.Errors)
	r := results(f)
	for id, res := range r {
		t.Logf("%s %s %s", id, res.Status, firstLine(res.Evidence+res.Reason))
	}
	if !strings.HasPrefix(f.Version, "16.") || !f.Encrypted {
		t.Fatalf("facts: %+v", f)
	}
	want("audit", r, map[string]verdict.Status{
		"MS-001": verdict.Fail, "MS-002": verdict.Fail, "MS-003": verdict.Fail, "MS-004": verdict.Pass, "MS-005": verdict.Fail,
		"MS-006": verdict.Fail, "MS-007": verdict.Fail, "MS-008": verdict.Unknown, // no CONTROL SERVER: hashes unreadable
	})
	if ev := r["MS-003"].Evidence; !strings.Contains(ev, "legacy") || !strings.Contains(ev, "test") || strings.Contains(ev, "ops") {
		t.Errorf("MS-003 evidence: %s", ev)
	}
	if ev := r["MS-007"].Evidence; !strings.Contains(ev, "sa") || !strings.Contains(ev, "ops") || strings.Contains(ev, "NETWORK SERVICE") {
		t.Errorf("MS-007 evidence: %s", ev)
	}

	// Without VIEW ANY DEFINITION the login sees only itself and sa: account rules must say unknown, not pass.
	want("lowpriv", results(collect("lowpriv")), map[string]verdict.Status{
		"MS-002": verdict.Unknown, "MS-003": verdict.Unknown, "MS-007": verdict.Unknown, "MS-008": verdict.Unknown,
		"MS-001": verdict.Fail, "MS-005": verdict.Fail, "MS-006": verdict.Fail,
	})

	// With a sysadmin login the password comparison runs.
	sa := results(collect("sa"))
	want("sa", sa, map[string]verdict.Status{"MS-008": verdict.Fail})
	if ev := sa["MS-008"].Evidence; !strings.Contains(ev, "legacy (blank)") || !strings.Contains(ev, "test (same as the name)") {
		t.Errorf("MS-008 evidence: %s", ev)
	}

	if _, err := Collect(ctx, MSSQL, host, port, Creds{User: "audit", Password: "wrong-pw-456"}); err == nil {
		t.Error("bad password accepted")
	} else if strings.Contains(err.Error(), "wrong-pw-456") {
		t.Errorf("error leaks the password: %v", err)
	}
}

func TestLiveOracle(t *testing.T) {
	if testing.Short() {
		t.Skip("live lab test")
	}
	host, port := labUp(t, "127.0.0.1:1521")
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	creds := func(user string) Creds { return Creds{User: user, Password: "Lab-Passw0rd", Database: "FREEPDB1"} }
	f, err := Collect(ctx, Oracle, host, port, creds("babaudit"))
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("version %s encrypted=%v errors=%v", f.Version, f.Encrypted, f.Errors)
	r := results(f)
	for id, res := range r {
		t.Logf("%s %s %s", id, res.Status, firstLine(res.Evidence+res.Reason))
	}
	if !strings.Contains(f.Version, "23.") || !f.Encrypted || len(f.Errors) != 0 {
		t.Fatalf("facts: %+v", f)
	}
	for id, w := range map[string]verdict.Status{"OR-001": verdict.Fail, "OR-002": verdict.Fail, "OR-003": verdict.Fail, "OR-004": verdict.Fail,
		"OR-005": verdict.Fail, "OR-006": verdict.Fail, "OR-007": verdict.Pass} {
		if r[id].Status != w {
			t.Errorf("%s: %+v, want %s", id, r[id], w)
		}
	}
	if ev := r["OR-005"].Evidence; !strings.Contains(ev, "OPS") || !strings.Contains(ev, "OPS2") || strings.Contains(ev, "SYSTEM") {
		t.Errorf("OR-005 evidence: %s", ev)
	}
	if ev := r["OR-002"].Evidence; !strings.Contains(ev, "SCOTT") {
		t.Errorf("OR-002 evidence: %s", ev)
	}

	// A user that can log in and read nothing: everything except the pre-login encryption answer is unknown.
	low, err := Collect(ctx, Oracle, host, port, creds("lowpriv"))
	if err != nil {
		t.Fatal(err)
	}
	for id, res := range results(low) {
		if id == "OR-001" {
			continue
		}
		if res.Status != verdict.Unknown {
			t.Errorf("lowpriv %s: %+v, want unknown", id, res)
		}
	}

	if _, err := Collect(ctx, Oracle, host, port, Creds{User: "babaudit", Password: "wrong-pw-789", Database: "FREEPDB1"}); err == nil {
		t.Error("bad password accepted")
	} else if strings.Contains(err.Error(), "wrong-pw-789") {
		t.Errorf("error leaks the password: %v", err)
	}
	if _, err := Collect(ctx, Oracle, host, port, Creds{User: "babaudit", Password: "Lab-Passw0rd"}); err == nil || !strings.Contains(err.Error(), "--db-name") {
		t.Errorf("a missing service name must say how to give one: %v", err)
	}
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}
