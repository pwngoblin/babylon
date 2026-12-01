package pack

import "testing"

// A user pack is a YAML file from disk; the loader must reject bad input with an error, never a panic.
func FuzzParsePack(f *testing.F) {
	defs, err := Builtin()
	if err != nil || len(defs) == 0 {
		f.Fatal("builtin packs")
	}
	f.Add([]byte("schema: 1\nchecks:\n  - id: X-1\n    name: n\n    kind: passive\n    severity: low\n    family: f\n    match: [{field: banner, regex: '(a+)+$'}]\n"))
	f.Add([]byte("schema: 1\nchecks: [{}]\n"))
	f.Add([]byte("a: &x [*x, *x]"))
	f.Fuzz(func(t *testing.T, b []byte) { Parse(b, "fuzz") })
}
