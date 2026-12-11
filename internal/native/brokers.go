package native

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"

	"babylon/internal/store"
)

// ---- Apache Cassandra (CQL native protocol) ----
//
// OPTIONS asks which CQL versions the server speaks; STARTUP opens a session. A server with authentication answers
// STARTUP with AUTHENTICATE (naming its authenticator); one without answers READY, meaning any client can read and
// write every keyspace. Nothing is queried, and the connection is closed right after the answer.

const (
	cqlOpError        = 0x00
	cqlOpStartup      = 0x01
	cqlOpReady        = 0x02
	cqlOpAuthenticate = 0x03
	cqlOpOptions      = 0x05
	cqlOpSupported    = 0x06
)

func cqlFrame(version, opcode byte, body []byte) []byte {
	h := []byte{version, 0, 0, 1, opcode, 0, 0, 0, 0}
	binary.BigEndian.PutUint32(h[5:], uint32(len(body)))
	return append(h, body...)
}

func cqlString(s string) []byte {
	return append([]byte{byte(len(s) >> 8), byte(len(s))}, s...)
}

// cqlStartupBody is the string map {CQL_VERSION: 3.0.0}.
func cqlStartupBody() []byte {
	return append(append([]byte{0, 1}, cqlString("CQL_VERSION")...), cqlString("3.0.0")...)
}

// cqlRead reads one response frame and returns its opcode and body.
func cqlRead(c net.Conn) (byte, []byte, error) {
	var h [9]byte
	if _, err := io.ReadFull(c, h[:]); err != nil {
		return 0, nil, err
	}
	if h[0]&0x80 == 0 || h[0]&0x7F < 3 || h[0]&0x7F > 5 {
		return 0, nil, fmt.Errorf("not a CQL response")
	}
	n := binary.BigEndian.Uint32(h[5:])
	if n > 64<<10 {
		return 0, nil, fmt.Errorf("CQL frame too large")
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(c, body); err != nil {
		return 0, nil, err
	}
	return h[4], body, nil
}

// cqlStr reads a [string] (2-byte length) at off.
func cqlStr(b []byte, off int) (string, int, bool) {
	if off+2 > len(b) {
		return "", 0, false
	}
	n := int(binary.BigEndian.Uint16(b[off:]))
	if off+2+n > len(b) {
		return "", 0, false
	}
	return string(b[off+2 : off+2+n]), off + 2 + n, true
}

// cqlSupported reads the CQL_VERSION list from a SUPPORTED body (a string multimap).
func cqlSupported(b []byte) []string {
	if len(b) < 2 {
		return nil
	}
	keys, off := int(binary.BigEndian.Uint16(b)), 2
	var out []string
	for i := 0; i < keys && i < 32; i++ {
		k, o, ok := cqlStr(b, off)
		if !ok || o+2 > len(b) {
			return out
		}
		vals := int(binary.BigEndian.Uint16(b[o:]))
		off = o + 2
		for j := 0; j < vals && j < 32; j++ {
			v, o2, ok := cqlStr(b, off)
			if !ok {
				return out
			}
			off = o2
			if k == "CQL_VERSION" {
				out = append(out, v)
			}
		}
	}
	return out
}

type cqlResult struct {
	version       byte
	cqlVersions   []string
	ready         bool
	authenticator string
}

// cqlAsk runs OPTIONS then STARTUP on one connection at one protocol version.
func cqlAsk(host string, port int, version byte) (cqlResult, error) {
	r := cqlResult{version: version}
	c, err := net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(port)), 4*time.Second)
	if err != nil {
		return r, err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(6 * time.Second))
	if _, err := c.Write(cqlFrame(version, cqlOpOptions, nil)); err != nil {
		return r, err
	}
	op, body, err := cqlRead(c)
	if err != nil {
		return r, err
	}
	if op != cqlOpSupported {
		return r, errUnsupportedCQL
	}
	r.cqlVersions = cqlSupported(body)
	if _, err := c.Write(cqlFrame(version, cqlOpStartup, cqlStartupBody())); err != nil {
		return r, err
	}
	op, body, err = cqlRead(c)
	if err != nil {
		return r, err
	}
	switch op {
	case cqlOpReady:
		r.ready = true
	case cqlOpAuthenticate:
		r.authenticator, _, _ = cqlStr(body, 0)
	case cqlOpError:
		return r, errUnsupportedCQL
	default:
		return r, fmt.Errorf("unexpected CQL opcode %d", op)
	}
	return r, nil
}

var errUnsupportedCQL = errors.New("CQL protocol version refused")

func cassandraRun(e *Env, s store.ServiceInfo) *Finding {
	var r cqlResult
	var err error
	for _, v := range []byte{4, 3} { // v4: Cassandra 2.2 to 5; v3: 2.1
		if r, err = cqlAsk(e.Address, s.Port, v); !errors.Is(err, errUnsupportedCQL) {
			break
		}
	}
	if err != nil || !r.ready {
		return nil
	}
	return &Finding{Title: "Apache Cassandra Unauthenticated Access", Severity: "high", CWEs: []string{"CWE-306"},
		Synopsis:    "The Cassandra native-protocol port accepts sessions without authentication.",
		Description: "The server answered a CQL STARTUP request with READY instead of asking for credentials, so any client that reaches this port can read, change and delete the data in every keyspace. Cassandra ships with AllowAllAuthenticator, which is this state.",
		Remediation: "Set authenticator: PasswordAuthenticator (and authorizer: CassandraAuthorizer) in cassandra.yaml, change the default cassandra superuser password, and limit the native transport port to client networks.",
		Evidence: fmt.Sprintf("CQL protocol v%d: OPTIONS -> SUPPORTED (CQL_VERSION %s); STARTUP CQL_VERSION=3.0.0 -> READY (no authentication requested)",
			r.version, strings.Join(r.cqlVersions, ", "))}
}

// ---- AMQP 0-9-1 (RabbitMQ and others) ----
//
// The protocol header makes the broker send Connection.Start, which names the product, its version and the SASL
// mechanisms on offer. Only when ANONYMOUS is offered does the probe answer, with Connection.StartOk choosing
// ANONYMOUS and no credentials: Connection.Tune means the broker let an anonymous client in, Connection.Close means it
// refused. The probe disconnects either way; no channel is opened and no queue is touched.

var amqpHeader = []byte("AMQP\x00\x00\x09\x01")

type amqpStart struct {
	props      map[string]string // string-valued server properties (product, version, platform, ...)
	mechanisms []string
}

// amqpFrame reads one frame and returns its type and payload.
func amqpFrame(c net.Conn) (byte, []byte, error) {
	var h [7]byte
	if _, err := io.ReadFull(c, h[:]); err != nil {
		return 0, nil, err
	}
	n := binary.BigEndian.Uint32(h[3:])
	if n > 128<<10 {
		return 0, nil, fmt.Errorf("AMQP frame too large")
	}
	payload := make([]byte, n+1) // + frame-end
	if _, err := io.ReadFull(c, payload); err != nil {
		return 0, nil, err
	}
	if payload[n] != 0xCE {
		return 0, nil, fmt.Errorf("bad AMQP frame end")
	}
	return h[0], payload[:n], nil
}

// amqpSkipValue returns the offset after a field value of type t at off.
func amqpSkipValue(b []byte, t byte, off int) (int, bool) {
	fixed := map[byte]int{'t': 1, 'b': 1, 'B': 1, 's': 2, 'u': 2, 'I': 4, 'i': 4, 'f': 4, 'l': 8, 'L': 8, 'd': 8, 'T': 8, 'D': 5, 'V': 0}
	if n, ok := fixed[t]; ok {
		return off + n, off+n <= len(b)
	}
	switch t {
	case 'S', 'x', 'F', 'A':
		if off+4 > len(b) {
			return 0, false
		}
		n := int(binary.BigEndian.Uint32(b[off:]))
		end := off + 4 + n
		return end, n >= 0 && end <= len(b)
	}
	return 0, false
}

// parseAMQPStart reads a Connection.Start method payload.
func parseAMQPStart(p []byte) (amqpStart, error) {
	var s amqpStart
	if len(p) < 4+2+4 || binary.BigEndian.Uint16(p) != 10 || binary.BigEndian.Uint16(p[2:]) != 10 {
		return s, fmt.Errorf("not Connection.Start")
	}
	off := 6 // class, method, version-major, version-minor
	tlen := int(binary.BigEndian.Uint32(p[off:]))
	off += 4
	end := off + tlen
	if end > len(p) {
		return s, fmt.Errorf("truncated server-properties")
	}
	s.props = map[string]string{}
	for off < end {
		kl := int(p[off])
		if off+1+kl+1 > end {
			break
		}
		key := string(p[off+1 : off+1+kl])
		t := p[off+1+kl]
		vo := off + 1 + kl + 1
		next, ok := amqpSkipValue(p, t, vo)
		if !ok || next > end {
			return s, fmt.Errorf("bad field %q", key)
		}
		if t == 'S' && len(s.props) < 16 {
			s.props[key] = string(p[vo+4 : next])
		}
		off = next
	}
	off = end
	if off+4 > len(p) {
		return s, fmt.Errorf("missing mechanisms")
	}
	ml := int(binary.BigEndian.Uint32(p[off:]))
	if off+4+ml > len(p) {
		return s, fmt.Errorf("truncated mechanisms")
	}
	s.mechanisms = strings.Fields(string(p[off+4 : off+4+ml]))
	return s, nil
}

// amqpStartOkAnonymous is Connection.StartOk: empty client-properties, mechanism ANONYMOUS, empty response, en_US.
func amqpStartOkAnonymous() []byte {
	var m bytes.Buffer
	m.Write([]byte{0, 10, 0, 11})    // Connection.StartOk
	m.Write([]byte{0, 0, 0, 0})      // client-properties: empty table
	m.WriteByte(9)                   // shortstr
	m.WriteString("ANONYMOUS")       //
	m.Write([]byte{0, 0, 0, 0})      // response: empty longstr
	m.WriteByte(5)                   // shortstr
	m.WriteString("en_US")           //
	f := []byte{1, 0, 0, 0, 0, 0, 0} // method frame, channel 0
	binary.BigEndian.PutUint32(f[3:], uint32(m.Len()))
	return append(append(f, m.Bytes()...), 0xCE)
}

type amqpResult struct {
	start     amqpStart
	anonymous bool   // ANONYMOUS offered
	accepted  bool   // and Connection.Tune came back
	refusal   string // Connection.Close reply text, if refused
}

func amqpAsk(host string, port int) (amqpResult, error) {
	var r amqpResult
	c, err := net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(port)), 4*time.Second)
	if err != nil {
		return r, err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(6 * time.Second))
	if _, err := c.Write(amqpHeader); err != nil {
		return r, err
	}
	typ, p, err := amqpFrame(c)
	if err != nil {
		return r, err
	}
	if typ != 1 {
		return r, fmt.Errorf("expected a method frame")
	}
	if r.start, err = parseAMQPStart(p); err != nil {
		return r, err
	}
	for _, m := range r.start.mechanisms {
		r.anonymous = r.anonymous || m == "ANONYMOUS"
	}
	if !r.anonymous {
		return r, nil
	}
	if _, err := c.Write(amqpStartOkAnonymous()); err != nil {
		return r, err
	}
	typ, p, err = amqpFrame(c)
	if err != nil {
		return r, nil // the broker hung up: not accepted
	}
	if typ == 1 && len(p) >= 4 && binary.BigEndian.Uint16(p) == 10 {
		switch binary.BigEndian.Uint16(p[2:]) {
		case 30: // Connection.Tune
			r.accepted = true
		case 50: // Connection.Close: reply-code, reply-text
			if len(p) >= 7 && 7+int(p[6]) <= len(p) {
				r.refusal = fmt.Sprintf("%d %s", binary.BigEndian.Uint16(p[4:]), p[7:7+int(p[6])])
			}
		}
	}
	return r, nil
}

func amqpRun(e *Env, s store.ServiceInfo) *Finding {
	r, err := amqpAsk(e.Address, s.Port)
	if err != nil || !r.accepted {
		return nil
	}
	product := strings.TrimSpace(r.start.props["product"] + " " + r.start.props["version"])
	if product == "" {
		product = "AMQP 0-9-1 broker"
	}
	return &Finding{Title: "AMQP Broker Allows Anonymous Login", Severity: "high", CWEs: []string{"CWE-306"},
		Synopsis:    "The message broker accepts AMQP connections without credentials.",
		Description: "The broker offered the SASL ANONYMOUS mechanism and accepted a connection that used it, so any client that reaches this port can connect as the broker's anonymous user and, with that user's permissions, read, publish and delete messages.",
		Remediation: "Remove ANONYMOUS from the broker's auth mechanisms (RabbitMQ: auth_mechanisms in rabbitmq.conf, or anonymous_login_user = none), keep the guest user restricted to loopback, and use TLS on 5671.",
		Evidence: fmt.Sprintf("%s; mechanisms offered: %s; Connection.StartOk with ANONYMOUS and no credentials -> Connection.Tune (accepted); the probe disconnected without opening a channel",
			product, strings.Join(r.start.mechanisms, " "))}
}

// tcpCheckNamed is tcpCheck that also runs on any TCP port Nmap identified as one of names, so a broker on a
// non-standard port is still checked.
func tcpCheckNamed(id, name string, ports []int, names []string, run func(e *Env, s store.ServiceInfo) *Finding) Check {
	match := func(e *Env) []store.ServiceInfo {
		var out []store.ServiceInfo
		for _, s := range e.Services {
			if s.Proto != "tcp" {
				continue
			}
			hit := false
			for _, p := range ports {
				hit = hit || s.Port == p
			}
			for _, n := range names {
				hit = hit || strings.EqualFold(s.Name, n)
			}
			if hit {
				out = append(out, s)
			}
		}
		return out
	}
	c := tcpCheck(id, name, ports, run)
	c.Needs = func(e *Env) string {
		if len(match(e)) == 0 {
			return fmt.Sprintf("no open service on port %v or named %v", ports, names)
		}
		return ""
	}
	c.Run = func(e *Env) []Finding {
		var out []Finding
		for _, s := range match(e) {
			if f := run(e, s); f != nil {
				f.Port, f.Proto = s.Port, "tcp"
				out = append(out, *f)
			}
		}
		return out
	}
	return c
}
