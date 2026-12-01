package native

import (
	"bytes"
	"testing"
	"time"
)

// Replies from the network are attacker-controlled. The BER/LDAP/MySQL/SNMP readers must never panic, never
// return a slice that outruns the input, and (for LDAP) always terminate.
func FuzzNetworkReplyParsers(f *testing.F) {
	f.Add([]byte{0x30, 0x0c, 0x02, 0x01, 0x01, 0x61, 0x07, 0x0a, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00})
	f.Add(ldapBindAnon())
	f.Add(ldapSearchBase(2, "dc=example,dc=com", "namingContexts"))
	f.Add(snmpGetRequest("public", 1, []int{1, 3, 6, 1, 2, 1, 1, 1, 0}))
	f.Add([]byte{0x0a, 0, 0, 0, 0x0a, '5', '.', '5', '.', '5', '-', '1', '0', '.', '5', 0})
	f.Add([]byte{0x30, 0x84, 0xff, 0xff, 0xff, 0xff})
	f.Add([]byte{0x30, 0x80})
	f.Fuzz(func(t *testing.T, b []byte) {
		if tag, content, rest, ok := lberNext(b); ok {
			if len(content)+len(rest) > len(b) {
				t.Fatalf("lberNext(%x) returned %d+%d bytes from %d (tag %x)", b, len(content), len(rest), len(b), tag)
			}
		}
		ldapMessages(b)
		ldapDNs(b)
		ldapResultCode(b)
		parseSNMPResponse(b)
		ParseMySQLGreeting(b)
		berNext(b)
	})
}

// Deep nesting and huge declared lengths must cost time and memory proportional to the input, not explode.
func TestNetworkReplyParsersSurviveHostileShapes(t *testing.T) {
	nested := bytes.Repeat([]byte{0x30, 0x80}, 1<<19) // half a million "constructed, indefinite length" headers
	longLen := append([]byte{0x30, 0x84, 0x7f, 0xff, 0xff, 0xff}, bytes.Repeat([]byte{0x04, 0x00}, 1<<18)...)
	start := time.Now()
	for _, b := range [][]byte{nested, longLen, bytes.Repeat([]byte{0x30, 0x01}, 1<<19)} {
		ldapMessages(b)
		ldapDNs(b)
		parseSNMPResponse(b)
		ParseMySQLGreeting(b)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("hostile shapes took %v", d)
	}
}
