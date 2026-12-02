package store

import (
	"context"
	"testing"
)

func TestCheckProofDistinguishesDetectedFromQuiet(t *testing.T) {
	st := openPerfStore(t)
	ctx := context.Background()
	exec := func(q string, a ...any) {
		t.Helper()
		if _, err := st.DB.ExecContext(ctx, q, a...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	exec(`INSERT INTO asset(id,address,first_seen,last_seen) VALUES(1,'10.0.0.1','2026-01-01','2026-01-01')`)
	for i, name := range []string{"lab", "lab", "other"} {
		exec(`INSERT INTO scan(id,name,template,targets_json,options_json,status) VALUES(?,?,?,?,?,?)`, i+1, name, "t", "[]", "{}", "completed")
	}
	exec(`INSERT INTO scan(id,name,template,targets_json,options_json,status) VALUES(4,'lab','t','[]','{}','cancelled')`)
	for _, r := range []struct {
		scan  int
		check string
	}{{1, "quiet-check"}, {2, "quiet-check"}, {1, "hit-check"}, {2, "hit-check"}, {3, "other-only"}, {4, "cancelled-only"}} {
		exec(`INSERT INTO check_run(scan_id,asset_id,check_id,state) VALUES(?,1,?,'ran')`, r.scan, r.check)
	}
	exec(`INSERT INTO finding(id,fingerprint,asset_id,title,severity) VALUES(1,'f1',1,'x','high')`)
	exec(`INSERT INTO finding_occurrence(finding_id,scan_id,engine,engine_ref) VALUES(1,1,'native','hit-check')`)
	exec(`INSERT INTO finding_occurrence(finding_id,scan_id,engine,engine_ref) VALUES(1,3,'native','other-only')`)

	proofs, n, err := st.CheckProofForScans(ctx, "lab")
	if err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Fatalf("scans considered = %d, want 2 (the two completed lab scans)", n)
	}
	if p := proofs["quiet-check"]; p.Ran != 2 || p.Hits != 0 {
		t.Errorf("quiet-check = %+v", p)
	}
	if p := proofs["hit-check"]; p.Ran != 2 || p.Hits != 1 {
		t.Errorf("hit-check = %+v", p)
	}
	exec(`INSERT INTO check_run(scan_id,asset_id,check_id,state,reason) VALUES(1,1,'skipped-check','skipped','no result'),(2,1,'skipped-check','skipped','no result'),(2,1,'skipped-check2','skipped','other')`)
	proofs, _, _ = st.CheckProofForScans(ctx, "lab")
	if proofs["skipped-check"].SkipReason != "no result" || proofs["skipped-check"].Ran != 0 {
		t.Errorf("skip reason: %+v", proofs["skipped-check"])
	}
	if _, ok := proofs["other-only"]; ok {
		t.Error("a scan with another name must not count")
	}
	if _, ok := proofs["cancelled-only"]; ok {
		t.Error("a cancelled scan must not count")
	}
}
