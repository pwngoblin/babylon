package matcher

import "testing"

func FuzzVersions(f *testing.F) {
	for _, s := range []string{"2.4.49", "8.9p1 Ubuntu 3ubuntu0.1", "9.6.20 - 9.6.23 or 11.14 - 11.18", "5.5.5-10.5.29", "1.0.x", "", "((", "1:2.3-4"} {
		f.Add(s, "1.0")
		f.Add("1.0", s)
	}
	f.Fuzz(func(t *testing.T, a, b string) {
		CleanVersion(a)
		ImpreciseVersion(a)
		UnwrapMariaDB(a)
		x := Compare(a, b)
		if y := Compare(b, a); x != -y {
			t.Fatalf("Compare(%q,%q)=%d but reverse=%d", a, b, x, y)
		}
	})
}
