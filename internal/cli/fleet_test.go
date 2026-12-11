package cli

import (
	"bytes"
	"context"
	"path/filepath"
	"strings"
	"testing"

	"babylon/internal/app"
	"babylon/internal/fleet"
)

const fleetDoc = `
version: 1
groups:
  - name: linux
    targets: [10.0.0.5]
    criticality: critical
    fragile: true
    ssh: {user: audit, password_env: FLEET_TEST_LINUX_PW, sudo: true, port: 2222}
  - name: pc
    targets: [10.0.0.8]
    assume_up: true
    timing: polite
    winrm: {user: scanner, password_env: FLEET_TEST_WIN_PW, insecure_tls: true}
`

func TestGroupOptionsMapToAnOrdinaryScan(t *testing.T) {
	f, err := fleet.Parse([]byte(fleetDoc))
	if err != nil {
		t.Fatal(err)
	}
	l := groupOptions(&f.Groups[0], "/h")
	if l.template != "credentialed" || l.sshUser != "audit" || l.sshPassEnv != "FLEET_TEST_LINUX_PW" || !l.sshSudo || l.sshPort != 2222 || l.winrmUser != "" {
		t.Errorf("linux options: %+v", l)
	}
	w := groupOptions(&f.Groups[1], "/h")
	if w.winrmUser != "scanner" || !w.winrmInsecure || !w.assumeUp || w.timing != "polite" || w.sshUser != "" {
		t.Errorf("windows options: %+v", w)
	}
}

func TestFleetScanNeedsConfirmationAndNeverDowngradesToUnauthenticated(t *testing.T) {
	f, _ := fleet.Parse([]byte(fleetDoc))
	home := t.TempDir()
	var out, errw bytes.Buffer
	ctx := context.Background()

	if err := runFleet(ctx, &out, &errw, f, home, "", false); err == nil || !strings.Contains(err.Error(), "--yes") {
		t.Fatalf("without --yes the fleet must not start, got %v", err)
	}

	t.Setenv("FLEET_TEST_LINUX_PW", "")
	t.Setenv("FLEET_TEST_WIN_PW", "")
	out.Reset()
	err := runFleet(ctx, &out, &errw, f, home, "", true)
	if err == nil || !strings.Contains(err.Error(), "did not complete") {
		t.Fatalf("groups with missing credentials must fail the run, got %v", err)
	}
	if !strings.Contains(out.String(), "NOT SCANNED") || !strings.Contains(out.String(), "FLEET_TEST_LINUX_PW") {
		t.Fatalf("summary must say which groups were not scanned and why:\n%s", out.String())
	}
	a, _ := app.Open(home)
	defer a.Close()
	if list, _ := a.St.ListScans(ctx); len(list) != 0 {
		t.Fatalf("a missing credential must not fall back to an unauthenticated scan; %d scan(s) were created", len(list))
	}
	if assets, _ := a.St.ListAssets(ctx); len(assets) != 0 {
		t.Fatalf("a group that is not scanned must not change asset settings: %v", assets)
	}
}

func TestFleetUnknownGroupIsRefused(t *testing.T) {
	f, _ := fleet.Parse([]byte(fleetDoc))
	var out, errw bytes.Buffer
	if err := runFleet(context.Background(), &out, &errw, f, t.TempDir(), "nope", true); err == nil {
		t.Fatal("an unknown --group must be an error")
	}
}

func TestFleetCheckReportsMissingEnvWithoutTouchingHosts(t *testing.T) {
	f, _ := fleet.Parse([]byte(fleetDoc))
	t.Setenv("FLEET_TEST_LINUX_PW", "x")
	t.Setenv("FLEET_TEST_WIN_PW", "")
	var out bytes.Buffer
	err := writeFleetCheck(&out, f)
	if err == nil || !strings.Contains(out.String(), "MISSING environment variable(s): FLEET_TEST_WIN_PW") || strings.Contains(out.String(), "FLEET_TEST_LINUX_PW") {
		t.Fatalf("err=%v output:\n%s", err, out.String())
	}
}

func TestExampleInventoryParsesAndKeyPathsExpand(t *testing.T) {
	f, err := fleet.Load("../../docs/examples/fleet.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var mac *fleet.Group
	for i := range f.Groups {
		if f.Groups[i].Name == "mac-laptops" {
			mac = &f.Groups[i]
		}
	}
	if mac == nil {
		t.Fatal("example has no mac-laptops group")
	}
	if k := filepath.ToSlash(groupOptions(mac, "/h").sshKey); strings.HasPrefix(k, "~") || !strings.HasSuffix(k, "/.ssh/babylon_audit") {
		t.Errorf("key path not expanded: %q", k)
	}
}
