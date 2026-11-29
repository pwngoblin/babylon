package cli

import (
	"bytes"
	"context"
	"path/filepath"
	"strings"
	"testing"

	"babylon/internal/model"
	"babylon/internal/store"
)

func TestFailedCredentialedAuditIsLoudInTheSummary(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "s.db"))
	if err != nil {
		t.Fatal(err)
	}
	st := store.New(db)
	defer st.Close()
	ctx := context.Background()
	id, _ := st.CreateScan(ctx, "", "credentialed", []string{"10.0.0.5"}, map[string]any{})
	st.IngestHost(ctx, id, model.Host{Address: "10.0.0.5", State: "up"})
	st.IngestHost(ctx, id, model.Host{Address: "10.0.0.6", State: "up"})
	a5, _ := st.AssetID(ctx, "10.0.0.5")
	a6, _ := st.AssetID(ctx, "10.0.0.6")
	if err := st.SaveAudit(ctx, id, store.AuditSession{AssetID: a5, Address: "10.0.0.5", Transport: "ssh", Result: "failed", Error: "ssh handshake: EOF"}, nil, nil); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveAudit(ctx, id, store.AuditSession{AssetID: a6, Address: "10.0.0.6", Transport: "ssh", Result: "ok"}, nil, nil); err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	writeAuditWarnings(&b, ctx, st, id)
	out := b.String()
	if !strings.Contains(out, "WARNING: credentialed audit failed on 10.0.0.5: ssh handshake: EOF") || !strings.Contains(out, "did NOT run") {
		t.Fatalf("failed audit must warn: %q", out)
	}
	if strings.Contains(out, "10.0.0.6") {
		t.Fatalf("a successful audit must not warn: %q", out)
	}
}
