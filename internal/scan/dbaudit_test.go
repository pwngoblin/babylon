package scan

import (
	"context"
	"errors"
	"strings"
	"testing"

	"babylon/internal/dbaudit"
	"babylon/internal/model"
	"babylon/internal/store"
)

func dbPort(n int, name string) model.Port {
	return model.Port{Number: n, Proto: "tcp", State: "open", Service: model.Service{Name: name}}
}

func TestDBAuditStageEndToEnd(t *testing.T) {
	st, id := cpeStore(t)
	ctx := context.Background()
	ingest(t, st, id, "10.0.0.9", "", dbPort(5432, "postgresql"), dbPort(3306, "mysql"), dbPort(80, "http"))
	var asked []string
	cfg := &DBAuditConfig{Creds: dbaudit.Creds{User: "audit", Password: "s3cretpw", Label: "lab"},
		Collect: func(_ context.Context, engine, host string, port int, _ dbaudit.Creds) (*dbaudit.Facts, error) {
			asked = append(asked, engine)
			if engine == dbaudit.MySQL {
				return nil, errors.New("access denied for user audit using password s3cretpw")
			}
			return &dbaudit.Facts{Engine: dbaudit.Postgres, Version: "11.16", Settings: map[string]string{
				"ssl": "off", "password_encryption": "scram-sha-256", "log_connections": "on", "log_disconnections": "on"}}, nil
		}}
	stage := dbAuditStage(st, cfg, nil)
	specs, err := stage.Plan(ctx, store.Scan{ID: id})
	if err != nil || len(specs) != 1 || len(specs[0].Targets) != 2 {
		t.Fatalf("plan must pick the two database services and not the web server: %+v %v", specs, err)
	}
	if err := stage.Handle(ctx, store.Job{ScanID: id, Targets: specs[0].Targets}); err != nil {
		t.Fatal(err)
	}
	rows, _ := st.ListFindings(ctx, id, "")
	var titles []string
	for _, r := range rows {
		titles = append(titles, r.Title)
		if r.Port != 5432 || r.Family != familyDBConfig || r.Confidence != "confirmed" {
			t.Errorf("finding: %+v", r)
		}
	}
	if len(rows) != 1 || !strings.Contains(titles[0], "does not offer TLS") {
		t.Fatalf("want only the PG-001 finding: %v", titles)
	}
	runs, _ := st.ListCheckRuns(ctx, id)
	states := map[string]string{}
	for _, r := range runs {
		states[r.CheckID] = r.State + ":" + r.Reason
	}
	if !strings.HasPrefix(states["pg-audit"], "ran") || !strings.HasPrefix(states["PG-001"], "ran") {
		t.Errorf("runs: %v", states)
	}
	if !strings.HasPrefix(states["mysql-audit"], "error") {
		t.Errorf("a failed login must be recorded as an error: %v", states)
	}
	if strings.Contains(states["mysql-audit"], "s3cretpw") {
		t.Errorf("password leaked into the check run: %s", states["mysql-audit"])
	}
	// HBA was not collected: rules that need it must be skipped, not passed.
	if !strings.HasPrefix(states["PG-003"], "skipped") {
		t.Errorf("PG-003 should be skipped when pg_hba is unreadable: %v", states["PG-003"])
	}
}

func TestDBAuditStageMongoDB(t *testing.T) {
	st, id := cpeStore(t)
	ctx := context.Background()
	ingest(t, st, id, "10.0.0.10", "", dbPort(27017, "mongodb"), dbPort(27018, "http"))
	cfg := &DBAuditConfig{Creds: dbaudit.Creds{User: "audit", Password: "s3cretpw"},
		Collect: func(_ context.Context, engine, _ string, port int, _ dbaudit.Creds) (*dbaudit.Facts, error) {
			if engine != dbaudit.MongoDB || port != 27017 {
				t.Errorf("asked to audit %s on %d", engine, port)
			}
			// Configuration readable, user list not (no viewUser privilege).
			return &dbaudit.Facts{Engine: dbaudit.MongoDB, Version: "8.0.4", Encrypted: true, Errors: []string{"users: not authorized"},
				Settings: map[string]string{"security.authorization": "enabled", "net.bindipall": "true", "security.javascriptenabled": "false"}}, nil
		}}
	stage := dbAuditStage(st, cfg, nil)
	specs, err := stage.Plan(ctx, store.Scan{ID: id})
	if err != nil || len(specs) != 1 || len(specs[0].Targets) != 1 {
		t.Fatalf("plan must pick only the MongoDB service: %+v %v", specs, err)
	}
	if err := stage.Handle(ctx, store.Job{ScanID: id, Targets: specs[0].Targets}); err != nil {
		t.Fatal(err)
	}
	rows, _ := st.ListFindings(ctx, id, "")
	if len(rows) != 1 || !strings.Contains(rows[0].Title, "listens on all network interfaces") || rows[0].Port != 27017 {
		t.Fatalf("want only the MG-003 finding: %+v", rows)
	}
	runs, _ := st.ListCheckRuns(ctx, id)
	states := map[string]string{}
	for _, r := range runs {
		states[r.CheckID] = r.State
	}
	for id, want := range map[string]string{"mongo-audit": "ran", "MG-001": "ran", "MG-002": "ran", "MG-003": "ran", "MG-004": "skipped", "MG-005": "ran"} {
		if states[id] != want {
			t.Errorf("%s: %q, want %q (all: %v)", id, states[id], want, states)
		}
	}
}

func TestDBAuditStageSQLServer(t *testing.T) {
	st, id := cpeStore(t)
	ctx := context.Background()
	ingest(t, st, id, "10.0.0.11", "", dbPort(1433, "ms-sql-s"))
	cfg := &DBAuditConfig{Creds: dbaudit.Creds{User: "audit", Password: "s3cretpw"},
		Collect: func(_ context.Context, engine, _ string, port int, _ dbaudit.Creds) (*dbaudit.Facts, error) {
			if engine != dbaudit.MSSQL || port != 1433 {
				t.Errorf("asked to audit %s on %d", engine, port)
			}
			return &dbaudit.Facts{Engine: dbaudit.MSSQL, Version: "16.0.4335.5", Encrypted: true,
				Errors:   []string{"logins: the audit login lacks VIEW ANY DEFINITION, so it sees only some logins"},
				Settings: map[string]string{"encryption": "required", "isintegratedsecurityonly": "1", "xp_cmdshell": "1", "ad hoc distributed queries": "0"}}, nil
		}}
	stage := dbAuditStage(st, cfg, nil)
	specs, err := stage.Plan(ctx, store.Scan{ID: id})
	if err != nil || len(specs) != 1 {
		t.Fatalf("plan: %+v %v", specs, err)
	}
	if err := stage.Handle(ctx, store.Job{ScanID: id, Targets: specs[0].Targets}); err != nil {
		t.Fatal(err)
	}
	rows, _ := st.ListFindings(ctx, id, "")
	if len(rows) != 1 || !strings.Contains(rows[0].Title, "xp_cmdshell") || rows[0].Severity != "high" {
		t.Fatalf("want only the MS-004 finding: %+v", rows)
	}
	runs, _ := st.ListCheckRuns(ctx, id)
	states := map[string]string{}
	for _, r := range runs {
		states[r.CheckID] = r.State
	}
	for id, want := range map[string]string{"mssql-audit": "ran", "MS-001": "ran", "MS-004": "ran", "MS-006": "ran", "MS-002": "skipped", "MS-007": "skipped", "MS-008": "skipped"} {
		if states[id] != want {
			t.Errorf("%s: %q, want %q", id, states[id], want)
		}
	}
}

func TestDBAuditStageOracle(t *testing.T) {
	st, id := cpeStore(t)
	ctx := context.Background()
	ingest(t, st, id, "10.0.0.12", "", dbPort(1521, "oracle-tns"))
	cfg := &DBAuditConfig{Creds: dbaudit.Creds{User: "audit", Password: "s3cretpw", Database: "ORCLPDB1"},
		Collect: func(_ context.Context, engine, _ string, port int, c dbaudit.Creds) (*dbaudit.Facts, error) {
			if engine != dbaudit.Oracle || port != 1521 || c.Database != "ORCLPDB1" {
				t.Errorf("asked to audit %s on %d (%s)", engine, port, c.Database)
			}
			return &dbaudit.Facts{Engine: dbaudit.Oracle, Version: "Oracle Database 19c", Encrypted: true,
				Settings: map[string]string{"network_encryption": "required", "read.parameters": "ok", "param.remote_os_authent": "TRUE"}}, nil
		}}
	stage := dbAuditStage(st, cfg, nil)
	specs, err := stage.Plan(ctx, store.Scan{ID: id})
	if err != nil || len(specs) != 1 {
		t.Fatalf("plan: %+v %v", specs, err)
	}
	if err := stage.Handle(ctx, store.Job{ScanID: id, Targets: specs[0].Targets}); err != nil {
		t.Fatal(err)
	}
	rows, _ := st.ListFindings(ctx, id, "")
	if len(rows) != 1 || !strings.Contains(rows[0].Title, "remote operating-system authentication") {
		t.Fatalf("want only the OR-007 finding: %+v", rows)
	}
	runs, _ := st.ListCheckRuns(ctx, id)
	states := map[string]string{}
	for _, r := range runs {
		states[r.CheckID] = r.State
	}
	for id, want := range map[string]string{"oracle-audit": "ran", "OR-001": "ran", "OR-007": "ran", "OR-002": "skipped", "OR-005": "skipped"} {
		if states[id] != want {
			t.Errorf("%s: %q, want %q", id, states[id], want)
		}
	}
}
