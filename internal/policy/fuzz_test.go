package policy

import "testing"

// Targets are typed by a person but can also arrive over the web API.
func FuzzParseTargets(f *testing.F) {
	for _, s := range []string{"10.0.0.0/24", "192.168.1.5", "host.example.com", "10.0.0.1-10.0.0.9", "::1", "2001:db8::/32", "0.0.0.0/0", "1.2.3.4/33", "a b", "", "10.0.0.1-", "[::1]:22"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) { ParseTargets([]string{s}) })
}
