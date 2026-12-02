package scan

import (
	"context"
	"runtime"
	"testing"

	"babylon/internal/store"
)

// A local audit must complete, be stored as an ordinary scan, and leave a result for the host. It runs the real
// collector on whatever machine runs the test (macOS or Linux), so nothing here depends on specific settings.
func TestAuditLocalStoresACompletedScan(t *testing.T) {
	if runtime.GOOS != "darwin" && runtime.GOOS != "linux" {
		t.Skip("local audit is for macOS and Linux")
	}
	db, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	st := store.New(db)
	defer st.Close()
	id, err := AuditLocal(context.Background(), st, nil)
	if err != nil {
		t.Fatal(err)
	}
	sm, err := st.GetScanSummary(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	if sm.Status != store.ScanCompleted || sm.Template != "credentialed" || len(sm.Targets) != 1 || sm.Targets[0] != localAddr {
		t.Fatalf("%+v", sm)
	}
	var sessions int
	st.DB.QueryRow(`SELECT COUNT(*) FROM audit_session WHERE scan_id=?`, id).Scan(&sessions)
	if sessions != 1 {
		t.Fatalf("audit sessions = %d, want 1", sessions)
	}
}
