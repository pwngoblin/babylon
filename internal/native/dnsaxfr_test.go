package native

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"reflect"
	"strings"
	"testing"
)

// dnsReply answers a TCP DNS request: it echoes the question and appends one empty-ish answer per type, each owned
// by the question name (compression pointer to offset 12).
func dnsReply(req []byte, rcode byte, types ...uint16) []byte {
	q := req[12:]
	end := 0
	for q[end] != 0 {
		end += int(q[end]) + 1
	}
	question := q[:end+1+4]
	msg := []byte{req[0], req[1], 0x84, rcode, 0, 1, byte(len(types) >> 8), byte(len(types)), 0, 0, 0, 0}
	msg = append(msg, question...)
	for _, t := range types {
		msg = append(msg, 0xC0, 0x0C, byte(t>>8), byte(t), 0, 1, 0, 0, 0, 60, 0, 4, 10, 0, 0, 1)
	}
	return append([]byte{byte(len(msg) >> 8), byte(len(msg))}, msg...)
}

func serveDNS(t *testing.T, rcode byte, types ...uint16) net.Addr {
	return serveTCP(t, func(c net.Conn) {
		var l [2]byte
		if _, err := io.ReadFull(c, l[:]); err != nil {
			return
		}
		req := make([]byte, binary.BigEndian.Uint16(l[:]))
		if _, err := io.ReadFull(c, req); err != nil {
			return
		}
		c.Write(dnsReply(req, rcode, types...))
	})
}

func noNames(string) ([]string, error) { return nil, errors.New("no PTR") }

func TestAXFRAcceptedIsReported(t *testing.T) {
	env, port := tcpEnv(serveDNS(t, 0, 6, 1, 1, 6)) // SOA, A, A, SOA: a transfer
	s := env.Services[0]
	_ = port
	got := axfrRunWith(env, s, noNames) // 127.0.0.1 -> candidate 0.0.127.in-addr.arpa
	if len(got) != 1 || got[0].Severity != "medium" || !strings.Contains(got[0].Evidence, "0.0.127.in-addr.arpa") ||
		!strings.Contains(got[0].Evidence, "4 records") || !strings.Contains(got[0].Evidence, "SOA") {
		t.Fatalf("%+v", got)
	}
}

func TestAXFRRefusedOrNotATransferIsNotReported(t *testing.T) {
	for name, addr := range map[string]net.Addr{
		"refused":    serveDNS(t, 5),       // REFUSED
		"notauth":    serveDNS(t, 9),       // NOTAUTH
		"no records": serveDNS(t, 0),       // NOERROR but empty
		"not an SOA": serveDNS(t, 0, 1, 1), // answers, but not a transfer
	} {
		env, _ := tcpEnv(addr)
		if got := axfrRunWith(env, env.Services[0], noNames); len(got) != 0 {
			t.Errorf("%s: %+v", name, got)
		}
	}
}

func TestAXFRClosedConnectionIsQuiet(t *testing.T) {
	env, _ := tcpEnv(serveTCP(t, func(c net.Conn) {}))
	if got := axfrRunWith(env, env.Services[0], noNames); len(got) != 0 {
		t.Errorf("%+v", got)
	}
}

func TestDNSZoneCandidates(t *testing.T) {
	lookup := func(string) ([]string, error) { return []string{"host.corp.example.com."}, nil }
	got := dnsZoneCandidates("192.168.88.111", lookup)
	want := []string{"corp.example.com", "example.com", "88.168.192.in-addr.arpa"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v want %v", got, want)
	}
	// A bare TLD is never a candidate; a single-label name gives only the reverse zone.
	got = dnsZoneCandidates("10.1.2.3", func(string) ([]string, error) { return []string{"printer.lan"}, nil })
	if !reflect.DeepEqual(got, []string{"2.1.10.in-addr.arpa"}) {
		t.Fatalf("got %v", got)
	}
	if got := dnsZoneCandidates("::1", noNames); len(got) != 0 {
		t.Errorf("IPv6 without PTR: %v", got)
	}
}

func TestAXFRQueryAndNameParsing(t *testing.T) {
	q, err := axfrQuery("example.com")
	if err != nil || binary.BigEndian.Uint16(q) != uint16(len(q)-2) || q[len(q)-3] != 252 {
		t.Fatalf("%v %v", q, err)
	}
	if _, err := axfrQuery("a..b"); err == nil {
		t.Error("empty label accepted")
	}
	// A compression loop must terminate.
	if _, _, err := dnsName([]byte{0xC0, 0x00}, 0); err == nil {
		t.Error("pointer loop accepted")
	}
	if _, err := parseAXFR([]byte{1, 2, 3}); err == nil {
		t.Error("short reply accepted")
	}
}

// ptrServer answers a PTR query with one PTR record pointing at target, and an AXFR for zone with a transfer.
func ptrServer(t *testing.T, target, zone string) net.Addr {
	return serveTCP(t, func(c net.Conn) {
		for {
			var l [2]byte
			if _, err := io.ReadFull(c, l[:]); err != nil {
				return
			}
			req := make([]byte, binary.BigEndian.Uint16(l[:]))
			if _, err := io.ReadFull(c, req); err != nil {
				return
			}
			qname, n, _ := dnsName(req, 12)
			qtype := binary.BigEndian.Uint16(req[n:])
			switch {
			case qtype == 12:
				q := req[12 : n+4]
				msg := append([]byte{req[0], req[1], 0x84, 0, 0, 1, 0, 1, 0, 0, 0, 0}, q...)
				var rdata []byte
				for _, lab := range strings.Split(target, ".") {
					rdata = append(append(rdata, byte(len(lab))), lab...)
				}
				rdata = append(rdata, 0)
				msg = append(msg, 0xC0, 0x0C, 0, 12, 0, 1, 0, 0, 0, 60, byte(len(rdata)>>8), byte(len(rdata)))
				msg = append(msg, rdata...)
				c.Write(append([]byte{byte(len(msg) >> 8), byte(len(msg))}, msg...))
			case qtype == 252 && qname == zone:
				c.Write(dnsReply(req, 0, 6, 1, 1, 6))
			default:
				c.Write(dnsReply(req, 5)) // REFUSED
			}
		}
	})
}

// The scanner's resolver knows nothing (noNames-like), but the server names itself: its domain is transferred.
func TestAXFRZoneFromServerOwnPTR(t *testing.T) {
	env, _ := tcpEnv(ptrServer(t, "ns.corp.example", "corp.example"))
	if got := serverPTR(env.Address, env.Services[0].Port, env.Address); !reflect.DeepEqual(got, []string{"ns.corp.example"}) {
		t.Fatalf("PTR: %v", got)
	}
	got := axfrRun(env, env.Services[0])
	if len(got) != 1 || !strings.Contains(got[0].Evidence, "zone corp.example: transfer accepted") {
		t.Fatalf("%+v", got)
	}
}

func TestReverseName(t *testing.T) {
	for in, want := range map[string]string{
		"192.0.2.10":  "10.2.0.192.in-addr.arpa",
		"2001:db8::1": "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa",
	} {
		if got, ok := reverseName(in); !ok || got != want {
			t.Errorf("%s: %q", in, got)
		}
	}
	if _, ok := reverseName("not-an-ip"); ok {
		t.Error("accepted a non-address")
	}
}

func FuzzParsePTRs(f *testing.F) {
	f.Add([]byte{0, 1, 0x84, 0, 0, 1, 0, 1, 0, 0, 0, 0, 1, 'a', 0, 0, 12, 0, 1, 0xC0, 0x0C, 0, 12, 0, 1, 0, 0, 0, 1, 0, 3, 1, 'b', 0})
	f.Fuzz(func(t *testing.T, b []byte) { parsePTRs(b) })
}
