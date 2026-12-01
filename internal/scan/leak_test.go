package scan

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"testing"

	"babylon/internal/audit"
	"babylon/internal/dbaudit"
	"babylon/internal/report"
	"babylon/internal/store"
)

// storedText returns every value of every table as one string, so a test can search the whole database.
func storedText(t *testing.T, st *store.Store) string {
	t.Helper()
	rows, err := st.DB.Query(`SELECT name FROM sqlite_master WHERE type='table'`)
	if err != nil {
		t.Fatal(err)
	}
	var tables []string
	for rows.Next() {
		var n string
		rows.Scan(&n)
		tables = append(tables, n)
	}
	rows.Close()
	var b strings.Builder
	for _, tb := range tables {
		r, err := st.DB.Query(`SELECT * FROM "` + tb + `"`)
		if err != nil {
			t.Fatal(err)
		}
		cols, _ := r.Columns()
		for r.Next() {
			vals := make([]any, len(cols))
			ptrs := make([]any, len(cols))
			for i := range vals {
				ptrs[i] = &vals[i]
			}
			r.Scan(ptrs...)
			for _, v := range vals {
				switch x := v.(type) {
				case []byte:
					b.Write(x)
				case sql.NullString:
					b.WriteString(x.String)
				default:
					fmt.Fprint(&b, x)
				}
				b.WriteByte('|')
			}
			b.WriteByte('\n')
		}
		r.Close()
	}
	return b.String()
}

func allReports(t *testing.T, st *store.Store, id int64) string {
	t.Helper()
	r, err := report.Build(context.Background(), st, id, "normal")
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	report.WriteJSON(&out, r)
	report.WriteMarkdown(&out, r)
	report.WriteHTML(&out, r)
	report.WriteCSV(&out, r)
	report.WriteNessus(&out, r)
	return out.String()
}

// Credentials are held in memory only. Whatever a login does (succeed, fail with a message that echoes the
// password, a host that prints it), the secret must appear nowhere in the database or in any report format.
func TestCredentialsNeverReachTheDatabaseOrReports(t *testing.T) {
	const secret = "Zx9-unique-p4ssw0rd-marker"
	const passphrase = "Qq7-unique-passphrase-marker"
	ctx := context.Background()

	t.Run("ssh login fails with the password in the error", func(t *testing.T) {
		st, id := cpeStore(t)
		ingest(t, st, id, "10.0.0.5", "")
		cfg := &AuditConfig{Creds: audit.Creds{User: "audit", Password: secret, Passphrase: passphrase, Label: "lab"},
			Connect: func(context.Context, string) (audit.Runner, func(), error) {
				return nil, nil, errors.New("ssh: unable to authenticate, attempted methods [password " + secret + "], key passphrase " + passphrase)
			}}
		if err := auditHost(ctx, ctx, st, cfg, id, "10.0.0.5"); err != nil {
			t.Fatal(err)
		}
		assertNoSecret(t, st, id, secret, passphrase)
	})

	t.Run("ssh audit succeeds", func(t *testing.T) {
		st, id := cpeStore(t)
		ingest(t, st, id, "10.0.0.5", "")
		cfg := &AuditConfig{Creds: audit.Creds{User: "audit", Password: secret, Label: "lab"},
			Connect: func(context.Context, string) (audit.Runner, func(), error) { return ubuntuHost(), func() {}, nil }}
		if err := auditHost(ctx, ctx, st, cfg, id, "10.0.0.5"); err != nil {
			t.Fatal(err)
		}
		assertNoSecret(t, st, id, secret, passphrase)
	})

	t.Run("database audit login fails", func(t *testing.T) {
		st, id := cpeStore(t)
		ingest(t, st, id, "10.0.0.9", "", dbPort(5432, "postgresql"))
		cfg := &DBAuditConfig{Creds: dbaudit.Creds{User: "audit", Password: secret, Label: "lab"},
			Collect: func(context.Context, string, string, int, dbaudit.Creds) (*dbaudit.Facts, error) {
				return nil, errors.New("FATAL: password authentication failed for user audit (password " + secret + ")")
			}}
		stage := dbAuditStage(st, cfg, nil)
		specs, err := stage.Plan(ctx, store.Scan{ID: id})
		if err != nil || len(specs) == 0 {
			t.Fatalf("plan: %v %v", specs, err)
		}
		if err := stage.Handle(ctx, store.Job{ScanID: id, Targets: specs[0].Targets}); err != nil {
			t.Fatal(err)
		}
		assertNoSecret(t, st, id, secret)
	})
}

func assertNoSecret(t *testing.T, st *store.Store, id int64, secrets ...string) {
	t.Helper()
	db := storedText(t, st)
	rep := allReports(t, st, id)
	for _, s := range secrets {
		if strings.Contains(db, s) {
			t.Errorf("secret %q is stored in the database", s)
		}
		if strings.Contains(rep, s) {
			t.Errorf("secret %q appears in a report", s)
		}
	}
	if len(db) < 100 {
		t.Fatalf("test did not read the database (got %d bytes)", len(db))
	}
}
