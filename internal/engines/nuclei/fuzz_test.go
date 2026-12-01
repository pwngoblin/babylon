package nuclei

import "testing"

func FuzzParseLine(f *testing.F) {
	f.Add([]byte(`{"template-id":"x","info":{"name":"n","severity":"high","tags":["a"]},"host":"h","matched-at":"http://h","type":"http","extracted-results":["1"]}`))
	f.Add([]byte(`{"info":null}`))
	f.Add([]byte(`[`))
	f.Fuzz(func(t *testing.T, b []byte) { ParseLine(b, "ref") })
}

// Template files come from a downloaded repository; indexing must survive any content.
func FuzzParseTemplate(f *testing.F) {
	f.Add([]byte("id: x\ninfo:\n  name: n\n  severity: high\n  tags: a,b\n  classification:\n    cve-id: CVE-2021-1\n    cpe: cpe:2.3:a:v:p:*\nhttp:\n  - path: ['/']\n"))
	f.Add([]byte("id: [1]\ninfo: 5\n"))
	f.Add([]byte("a: &x [*x]"))
	f.Fuzz(func(t *testing.T, b []byte) { ParseTemplate("fuzz.yaml", b) })
}
