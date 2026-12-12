package native

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"strconv"
	"strings"
	"testing"
)

// Every Check literal written in this package must be reachable from Builtin. A check that is defined and unit-tested
// but missing from the registration list never runs, and nothing else notices: on 2026-12-12 a conflict resolution
// dropped tlsHostname from the list while its own tests kept passing.
func TestEveryDefinedCheckIsRegistered(t *testing.T) {
	registered := map[string]bool{}
	for _, c := range Builtin() {
		registered[c.ID] = true
	}
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	found := 0
	for _, e := range entries {
		name := e.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(f, func(n ast.Node) bool {
			lit, ok := n.(*ast.CompositeLit)
			if !ok {
				return true
			}
			if id, ok := lit.Type.(*ast.Ident); !ok || id.Name != "Check" {
				return true
			}
			for _, el := range lit.Elts {
				kv, ok := el.(*ast.KeyValueExpr)
				if !ok {
					continue
				}
				if k, ok := kv.Key.(*ast.Ident); !ok || k.Name != "ID" {
					continue
				}
				bl, ok := kv.Value.(*ast.BasicLit)
				if !ok {
					continue
				}
				id, err := strconv.Unquote(bl.Value)
				if err != nil {
					t.Fatal(err)
				}
				found++
				if !registered[id] {
					t.Errorf("%s defines check %q, but Builtin() does not return it (add it to the list in checks.go)", fset.Position(lit.Pos()), id)
				}
			}
			return true
		})
	}
	if found < 20 {
		t.Fatalf("found only %d Check literals: the scan is broken", found)
	}
}
