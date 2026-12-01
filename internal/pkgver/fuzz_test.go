package pkgver

import "testing"

// Version strings come from a remote host and from advisory feeds. Comparison must never panic, must be
// reflexive, and must be antisymmetric (a<b implies b>a) under every scheme.
func FuzzCompare(f *testing.F) {
	for _, s := range []string{"1.0", "1:1.0-1", "2.4.49-1ubuntu1~20.04.1", "1.2.3-r4", "1.2.3_rc1-r0", "0:2.28-251.el8_10.2", "1.0~beta", "1.0^git1", "", "-", "~", "9999999999999999999999.1"} {
		f.Add(s, "1.0")
		f.Add("1.0", s)
	}
	f.Fuzz(func(t *testing.T, a, b string) {
		for _, scheme := range []string{"deb", "rpm", "apk"} {
			ab, ok := Compare(scheme, a, b)
			if !ok {
				t.Fatalf("known scheme %s reported unknown", scheme)
			}
			ba, _ := Compare(scheme, b, a)
			if ab != -ba {
				t.Fatalf("%s: Compare(%q,%q)=%d but Compare(%q,%q)=%d", scheme, a, b, ab, b, a, ba)
			}
			if aa, _ := Compare(scheme, a, a); aa != 0 {
				t.Fatalf("%s: %q is not equal to itself", scheme, a)
			}
		}
	})
}
