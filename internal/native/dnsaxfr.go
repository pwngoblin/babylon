package native

import (
	"encoding/binary"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"babylon/internal/store"
)

// DNS zone transfer (AXFR). A name server that hands its whole zone to anyone who asks tells an attacker every host
// name and address in the zone. The probe is read-only: one AXFR request over TCP per candidate zone, and only the
// first reply message is read (the record count of that message and a few owner names go into the evidence).
//
// A scan does not know the zone names, so the candidates come from the host itself: the parent domains of its
// reverse-DNS name, and the IPv4 /24 reverse zone. A server that is not authoritative for a candidate answers
// REFUSED or NOTAUTH, which is not a finding.

const maxAXFRCandidates = 4

// dnsZoneCandidates returns zones worth asking one server about, most specific first, without duplicates.
func dnsZoneCandidates(addr string, lookup func(string) ([]string, error)) []string {
	var out []string
	seen := map[string]bool{}
	add := func(z string) {
		z = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(z), "."))
		if z != "" && !seen[z] && len(out) < maxAXFRCandidates {
			seen[z] = true
			out = append(out, z)
		}
	}
	if names, err := lookup(addr); err == nil {
		for _, n := range names {
			labels := strings.Split(strings.TrimSuffix(strings.ToLower(n), "."), ".")
			// Parent domains with at least two labels: "example.lan" yes, the bare TLD "lan" no.
			for i := 1; i+2 <= len(labels); i++ {
				add(strings.Join(labels[i:], "."))
			}
		}
	}
	if ip := net.ParseIP(addr); ip != nil && ip.To4() != nil {
		b := ip.To4()
		add(fmt.Sprintf("%d.%d.%d.in-addr.arpa", b[2], b[1], b[0]))
	}
	return out
}

// axfrQuery builds a TCP-framed AXFR request for zone.
func axfrQuery(zone string) ([]byte, error) { return dnsTCPQuery(zone, 252) }

// dnsTCPQuery builds a TCP-framed query for name and qtype (class IN).
func dnsTCPQuery(zone string, qtype uint16) ([]byte, error) {
	msg := []byte{0x42, 0x42, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0} // id, standard query, one question
	for _, l := range strings.Split(strings.Trim(zone, "."), ".") {
		if l == "" || len(l) > 63 {
			return nil, fmt.Errorf("bad zone name %q", zone)
		}
		msg = append(msg, byte(len(l)))
		msg = append(msg, l...)
	}
	msg = append(msg, 0, byte(qtype>>8), byte(qtype), 0, 1) // root label, QTYPE, QCLASS IN
	return append([]byte{byte(len(msg) >> 8), byte(len(msg))}, msg...), nil
}

// dnsName reads a possibly compressed name at off and returns it with the offset after it.
func dnsName(msg []byte, off int) (string, int, error) {
	var labels []string
	next, jumped := 0, false
	for hops := 0; hops < 32; hops++ {
		if off >= len(msg) {
			return "", 0, fmt.Errorf("truncated name")
		}
		l := int(msg[off])
		switch {
		case l == 0:
			if !jumped {
				next = off + 1
			}
			return strings.Join(labels, "."), next, nil
		case l&0xC0 == 0xC0:
			if off+1 >= len(msg) {
				return "", 0, fmt.Errorf("truncated pointer")
			}
			if !jumped {
				next = off + 2
			}
			off, jumped = int(binary.BigEndian.Uint16(msg[off:])&0x3FFF), true
		case l&0xC0 != 0:
			return "", 0, fmt.Errorf("bad label")
		default:
			if off+1+l > len(msg) {
				return "", 0, fmt.Errorf("truncated label")
			}
			labels = append(labels, string(msg[off+1:off+1+l]))
			off += 1 + l
		}
	}
	return "", 0, fmt.Errorf("name loop")
}

var dnsTypeNames = map[uint16]string{1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA", 33: "SRV"}

type axfrReply struct {
	rcode   int
	answers int
	records []string // "name TYPE", a few
	soa     bool     // the first answer is the zone's SOA, as a real transfer begins
}

// parseAXFR reads the first reply message (without the TCP length prefix).
func parseAXFR(msg []byte) (axfrReply, error) {
	var r axfrReply
	if len(msg) < 12 {
		return r, fmt.Errorf("short reply")
	}
	r.rcode = int(msg[3] & 0x0F)
	qd, an := int(binary.BigEndian.Uint16(msg[4:])), int(binary.BigEndian.Uint16(msg[6:]))
	off := 12
	for i := 0; i < qd; i++ {
		_, n, err := dnsName(msg, off)
		if err != nil || n+4 > len(msg) {
			return r, fmt.Errorf("bad question")
		}
		off = n + 4
	}
	r.answers = an
	for i := 0; i < an; i++ {
		name, n, err := dnsName(msg, off)
		if err != nil || n+10 > len(msg) {
			break
		}
		typ := binary.BigEndian.Uint16(msg[n:])
		rdlen := int(binary.BigEndian.Uint16(msg[n+8:]))
		if i == 0 {
			r.soa = typ == 6
		}
		if len(r.records) < 5 {
			t := dnsTypeNames[typ]
			if t == "" {
				t = "TYPE" + strconv.Itoa(int(typ))
			}
			r.records = append(r.records, name+" "+t)
		}
		off = n + 10 + rdlen
		if off > len(msg) {
			break
		}
	}
	return r, nil
}

// axfrAsk sends one AXFR request and returns the parsed first reply message.
func axfrAsk(host string, port int, zone string) (axfrReply, error) {
	q, err := axfrQuery(zone)
	if err != nil {
		return axfrReply{}, err
	}
	msg, err := dnsTCPExchange(host, port, q)
	if err != nil {
		return axfrReply{}, err
	}
	return parseAXFR(msg)
}

func readFull(c net.Conn, b []byte) (int, error) {
	n := 0
	for n < len(b) {
		m, err := c.Read(b[n:])
		n += m
		if err != nil {
			return n, err
		}
	}
	return n, nil
}

// dnsTCPExchange sends one TCP-framed query and returns the reply message without its length prefix.
func dnsTCPExchange(host string, port int, q []byte) ([]byte, error) {
	c, err := net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(port)), 4*time.Second)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(6 * time.Second))
	if _, err := c.Write(q); err != nil {
		return nil, err
	}
	var lenBuf [2]byte
	if _, err := readFull(c, lenBuf[:]); err != nil {
		return nil, err
	}
	msg := make([]byte, int(binary.BigEndian.Uint16(lenBuf[:])))
	if _, err := readFull(c, msg); err != nil {
		return nil, err
	}
	return msg, nil
}

// reverseName returns the in-addr.arpa / ip6.arpa name of an address.
func reverseName(addr string) (string, bool) {
	ip := net.ParseIP(addr)
	if ip == nil {
		return "", false
	}
	if v4 := ip.To4(); v4 != nil {
		return fmt.Sprintf("%d.%d.%d.%d.in-addr.arpa", v4[3], v4[2], v4[1], v4[0]), true
	}
	const hex = "0123456789abcdef"
	var b strings.Builder
	for i := len(ip) - 1; i >= 0; i-- {
		b.WriteByte(hex[ip[i]&0x0F])
		b.WriteByte('.')
		b.WriteByte(hex[ip[i]>>4])
		b.WriteByte('.')
	}
	return b.String() + "ip6.arpa", true
}

// parsePTRs returns the PTR targets in a reply.
func parsePTRs(msg []byte) []string {
	if len(msg) < 12 || msg[3]&0x0F != 0 {
		return nil
	}
	qd, an := int(binary.BigEndian.Uint16(msg[4:])), int(binary.BigEndian.Uint16(msg[6:]))
	off := 12
	for i := 0; i < qd; i++ {
		_, n, err := dnsName(msg, off)
		if err != nil || n+4 > len(msg) {
			return nil
		}
		off = n + 4
	}
	var out []string
	for i := 0; i < an && i < 16; i++ {
		_, n, err := dnsName(msg, off)
		if err != nil || n+10 > len(msg) {
			break
		}
		typ := binary.BigEndian.Uint16(msg[n:])
		rdlen := int(binary.BigEndian.Uint16(msg[n+8:]))
		if n+10+rdlen > len(msg) {
			break
		}
		if typ == 12 {
			if name, _, err := dnsName(msg, n+10); err == nil && name != "" {
				out = append(out, name)
			}
		}
		off = n + 10 + rdlen
	}
	return out
}

// serverPTR asks the name server itself for the PTR of its own address. An internal server usually knows its own
// name when the scanner's resolver does not, and that name's domain is the zone most worth asking about.
func serverPTR(host string, port int, addr string) []string {
	name, ok := reverseName(addr)
	if !ok {
		return nil
	}
	q, err := dnsTCPQuery(name, 12)
	if err != nil {
		return nil
	}
	msg, err := dnsTCPExchange(host, port, q)
	if err != nil {
		return nil
	}
	return parsePTRs(msg)
}

func axfrRun(e *Env, s store.ServiceInfo) []Finding {
	return axfrRunWith(e, s, func(addr string) ([]string, error) {
		names := serverPTR(e.Address, s.Port, addr) // the server's own answer first
		if more, err := net.LookupAddr(addr); err == nil {
			names = append(names, more...)
		}
		return names, nil
	})
}

func axfrRunWith(e *Env, s store.ServiceInfo, lookup func(string) ([]string, error)) []Finding {
	var open []string
	var evidence []string
	for _, zone := range dnsZoneCandidates(e.Address, lookup) {
		r, err := axfrAsk(e.Address, s.Port, zone)
		if err != nil || r.rcode != 0 || !r.soa || r.answers < 2 {
			continue // refused, not authoritative, or not a transfer
		}
		open = append(open, zone)
		evidence = append(evidence, fmt.Sprintf("zone %s: transfer accepted, %d records in the first message, e.g. %s",
			zone, r.answers, strings.Join(r.records, "; ")))
	}
	if len(open) == 0 {
		return nil
	}
	return []Finding{{Title: "DNS Server Zone Transfer Information Disclosure (AXFR)", Severity: "medium",
		Synopsis:    "The name server hands out a complete DNS zone to any client that asks.",
		Description: "A zone transfer (AXFR) is meant for secondary name servers. When it is allowed for everyone, an attacker learns every host name and address in the zone (" + strings.Join(open, ", ") + "), which maps the internal network without sending a single probe to those hosts.",
		Remediation: "Restrict zone transfers to the secondary servers by address (BIND: allow-transfer; dnsmasq and Windows DNS: limit transfers to listed servers) and, where possible, protect them with TSIG.",
		Evidence:    strings.Join(evidence, "\n")}}
}
