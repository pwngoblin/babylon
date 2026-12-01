// Package arch holds a test that keeps the package layering from drifting. It has no non-test code.
package arch

import (
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

const mod = "babylon/internal/"

// imports returns the babylon/internal packages (relative names) that the non-test files of dir import.
func imports(t *testing.T, dir string) []string {
	t.Helper()
	files, _ := filepath.Glob(filepath.Join(dir, "*.go"))
	seen := map[string]bool{}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		af, err := parser.ParseFile(token.NewFileSet(), f, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		for _, im := range af.Imports {
			p := strings.Trim(im.Path.Value, `"`)
			if strings.HasPrefix(p, mod) {
				seen[strings.TrimPrefix(p, mod)] = true
			}
		}
	}
	out := make([]string, 0, len(seen))
	for p := range seen {
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

// Leaves import no other Babylon package: they are the shared vocabulary.
var leaves = []string{"model", "pkgver", "policy", "winrel", "correlate", "verdict", "errors"}

// forbidden lists direct imports that must not come back, with the reason.
var forbidden = map[string]map[string]string{
	"report":   {"feeds": "reports need feed freshness data (intel), not the downloader"},
	"dbaudit":  {"audit": "database audits share only the result type (verdict), not the SSH/OSV audit package"},
	"netaudit": {"audit": "device-config audits share only the result type (verdict), not the SSH/OSV audit package"},
	"store":    {},
}

func TestLayering(t *testing.T) {
	for _, pkg := range leaves {
		if got := imports(t, filepath.Join("..", pkg)); len(got) > 0 {
			t.Errorf("%s is a leaf package but imports %v", pkg, got)
		}
	}
	for pkg, bad := range forbidden {
		for _, got := range imports(t, filepath.Join("..", pkg)) {
			if why, ok := bad[got]; ok {
				t.Errorf("%s must not import %s: %s", pkg, got, why)
			}
		}
	}
	// the store sits just above the leaves: it may know the data model and nothing else
	for _, got := range imports(t, filepath.Join("..", "store")) {
		if got != "model" {
			t.Errorf("store imports %s; it may import only model", got)
		}
	}
	if _, err := os.Stat(filepath.Join("..", "verdict")); err != nil {
		t.Fatal(err)
	}
}
