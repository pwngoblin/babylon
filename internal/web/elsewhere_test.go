package web

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// A scan started from the terminal must show as running in the UI, must not offer a second concurrent run, and
// must not be deleted underneath the process that is scanning.
func TestScanRunningInAnotherProcessIsVisibleAndProtected(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	id, err := h.app.St.CreateScan(ctx, "cli scan", "basic", []string{"10.0.0.5"}, map[string]any{})
	if err != nil {
		t.Fatal(err)
	}
	if err := h.app.St.TouchLease(ctx, id, "pid 4242 on laptop", time.Now()); err != nil {
		t.Fatal(err)
	}

	var list []struct {
		ID               int64  `json:"ID"`
		Running          bool   `json:"running"`
		RunningElsewhere string `json:"running_elsewhere"`
	}
	if err := json.Unmarshal(h.do("GET", "/api/scans", "").Body.Bytes(), &list); err != nil || len(list) != 1 {
		t.Fatalf("list: %v %v", err, list)
	}
	if list[0].Running || list[0].RunningElsewhere != "pid 4242 on laptop" {
		t.Fatalf("want running_elsewhere set and running false, got %+v", list[0])
	}

	if rr := h.do("POST", "/api/scans/1/resume", ""); rr.Code != 409 || !strings.Contains(rr.Body.String(), "another process") {
		t.Fatalf("resume of a scan running elsewhere must be refused, got %d %s", rr.Code, rr.Body.String())
	}
	if rr := h.do("DELETE", "/api/scans/1", ""); rr.Code != 409 {
		t.Fatalf("delete of a scan running elsewhere must be refused, got %d", rr.Code)
	}

	// Once the lease is released (the CLI finished or crashed) the scan is an ordinary stopped scan again.
	h.app.St.ReleaseLease(ctx, id, "pid 4242 on laptop")
	list = nil // Unmarshal keeps old values for omitted fields
	if err := json.Unmarshal(h.do("GET", "/api/scans", "").Body.Bytes(), &list); err != nil || list[0].RunningElsewhere != "" {
		t.Fatalf("lease released but still shown as running elsewhere: %+v", list)
	}
}
