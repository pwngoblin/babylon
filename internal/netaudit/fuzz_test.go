package netaudit

import "testing"

func FuzzParseConfig(f *testing.F) {
	f.Add("hostname r1\nline vty 0 4\n transport input telnet\n password 7 0822455D0A16\n!\ninterface Gi0/0\n ip address 10.0.0.1 255.255.255.0\n")
	f.Add("\n\n  \n   x\n")
	f.Fuzz(func(t *testing.T, s string) {
		c := Parse(s)
		for _, r := range RulesFor("cisco-ios") {
			r.Eval(c)
		}
	})
}
