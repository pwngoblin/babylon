package native

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"strings"
	"testing"
)

// ---- Cassandra ----

// cqlServer answers OPTIONS with SUPPORTED and STARTUP with startupOp (READY or AUTHENTICATE). It refuses protocol
// versions above maxVersion with an ERROR, like a real server.
func cqlServer(t *testing.T, maxVersion, startupOp byte) net.Addr {
	return serveTCP(t, func(c net.Conn) {
		for {
			var h [9]byte
			if _, err := io.ReadFull(c, h[:]); err != nil {
				return
			}
			body := make([]byte, binary.BigEndian.Uint32(h[5:]))
			io.ReadFull(c, body)
			v := h[0]
			if v > maxVersion {
				c.Write(cqlFrame(0x80|maxVersion, cqlOpError, append([]byte{0, 0, 0, 0x0a}, cqlString("Invalid or unsupported protocol version")...)))
				return
			}
			switch h[4] {
			case cqlOpOptions:
				sup := append([]byte{0, 1}, cqlString("CQL_VERSION")...)
				sup = append(append(sup, 0, 1), cqlString("3.4.7")...)
				c.Write(cqlFrame(0x80|v, cqlOpSupported, sup))
			case cqlOpStartup:
				if !bytes.Contains(body, []byte("CQL_VERSION")) {
					t.Errorf("STARTUP without CQL_VERSION: % x", body)
				}
				var b []byte
				if startupOp == cqlOpAuthenticate {
					b = cqlString("org.apache.cassandra.auth.PasswordAuthenticator")
				}
				c.Write(cqlFrame(0x80|v, startupOp, b))
			default:
				t.Errorf("unexpected opcode %d: only OPTIONS and STARTUP may be sent", h[4])
				return
			}
		}
	})
}

func TestCassandraUnauth(t *testing.T) {
	env, port := tcpEnv(cqlServer(t, 4, cqlOpReady))
	got := tcpCheck("c", "c", []int{port}, cassandraRun).Run(env)
	if len(got) != 1 || got[0].Severity != "high" || !strings.Contains(got[0].Evidence, "READY") || !strings.Contains(got[0].Evidence, "3.4.7") {
		t.Fatalf("%+v", got)
	}
	// An old server that speaks only v3 is still checked.
	env, port = tcpEnv(cqlServer(t, 3, cqlOpReady))
	if got := tcpCheck("c", "c", []int{port}, cassandraRun).Run(env); len(got) != 1 || !strings.Contains(got[0].Evidence, "v3") {
		t.Fatalf("v3 fallback: %+v", got)
	}
	// Authentication enabled: no finding.
	env, port = tcpEnv(cqlServer(t, 4, cqlOpAuthenticate))
	if got := tcpCheck("c", "c", []int{port}, cassandraRun).Run(env); len(got) != 0 {
		t.Fatalf("authenticated server flagged: %+v", got)
	}
	// Not CQL at all.
	env, port = tcpEnv(serveTCP(t, func(c net.Conn) { c.Write([]byte("HTTP/1.1 400 Bad Request\r\n\r\n")) }))
	if got := tcpCheck("c", "c", []int{port}, cassandraRun).Run(env); len(got) != 0 {
		t.Fatalf("%+v", got)
	}
}

// ---- AMQP ----

func amqpMethodFrame(payload []byte) []byte {
	f := []byte{1, 0, 0, 0, 0, 0, 0}
	binary.BigEndian.PutUint32(f[3:], uint32(len(payload)))
	return append(append(f, payload...), 0xCE)
}

func amqpStartPayload(mechs string) []byte {
	var tbl bytes.Buffer
	field := func(k string, t byte, v []byte) {
		tbl.WriteByte(byte(len(k)))
		tbl.WriteString(k)
		tbl.WriteByte(t)
		tbl.Write(v)
	}
	long := func(s string) []byte {
		b := make([]byte, 4, 4+len(s))
		binary.BigEndian.PutUint32(b, uint32(len(s)))
		return append(b, s...)
	}
	// A nested capabilities table and a boolean, as RabbitMQ sends, must be skipped correctly.
	caps := append(append([]byte{byte(len("publisher_confirms"))}, "publisher_confirms"...), 't', 1)
	field("capabilities", 'F', long(string(caps)))
	field("product", 'S', long("RabbitMQ"))
	field("version", 'S', long("4.1.0"))
	p := []byte{0, 10, 0, 10, 0, 9}
	p = append(p, long(tbl.String())...)
	p = append(p, long(mechs)...)
	return append(p, long("en_US")...)
}

// amqpServer sends Connection.Start, then answers an ANONYMOUS StartOk with Tune (accept) or Close 403.
func amqpServer(t *testing.T, mechs string, accept bool) net.Addr {
	return serveTCP(t, func(c net.Conn) {
		hdr := make([]byte, 8)
		if _, err := io.ReadFull(c, hdr); err != nil || string(hdr) != string(amqpHeader) {
			return
		}
		c.Write(amqpMethodFrame(amqpStartPayload(mechs)))
		var h [7]byte
		if _, err := io.ReadFull(c, h[:]); err != nil {
			return
		}
		p := make([]byte, binary.BigEndian.Uint32(h[3:])+1)
		io.ReadFull(c, p)
		if binary.BigEndian.Uint16(p[2:]) != 11 || !bytes.Contains(p, []byte("ANONYMOUS")) {
			t.Errorf("only StartOk with ANONYMOUS may be sent: % x", p)
		}
		if accept {
			c.Write(amqpMethodFrame([]byte{0, 10, 0, 30, 0, 0, 0, 2, 0, 0, 0, 0x3c}))
		} else {
			txt := "ACCESS_REFUSED - Login was refused"
			c.Write(amqpMethodFrame(append(append([]byte{0, 10, 0, 50, 1, 0x93, byte(len(txt))}, txt...), 0, 0, 0, 0)))
		}
		// Nothing more may arrive: no channel is opened.
		if n, _ := c.Read(make([]byte, 16)); n > 0 {
			t.Errorf("the probe sent more after the answer")
		}
	})
}

func TestAMQPAnonymous(t *testing.T) {
	env, port := tcpEnv(amqpServer(t, "ANONYMOUS PLAIN AMQPLAIN", true))
	got := tcpCheck("a", "a", []int{port}, amqpRun).Run(env)
	if len(got) != 1 || !strings.Contains(got[0].Evidence, "RabbitMQ 4.1.0") || !strings.Contains(got[0].Evidence, "Tune") {
		t.Fatalf("%+v", got)
	}
	// ANONYMOUS offered but the anonymous user is refused (RabbitMQ 4 default for remote clients): no finding.
	env, port = tcpEnv(amqpServer(t, "ANONYMOUS PLAIN AMQPLAIN", false))
	if got := tcpCheck("a", "a", []int{port}, amqpRun).Run(env); len(got) != 0 {
		t.Fatalf("refused login flagged: %+v", got)
	}
	r, err := amqpAsk(env.Address, port)
	if err != nil || r.accepted || !strings.Contains(r.refusal, "403 ACCESS_REFUSED") {
		t.Fatalf("refusal not read: %+v %v", r, err)
	}
	// ANONYMOUS not offered: the probe answers nothing and reports nothing.
	plainOnly := serveTCP(t, func(c net.Conn) {
		io.ReadFull(c, make([]byte, 8))
		c.Write(amqpMethodFrame(amqpStartPayload("PLAIN AMQPLAIN")))
		if n, _ := c.Read(make([]byte, 16)); n > 0 {
			t.Errorf("the probe answered a broker that does not offer ANONYMOUS")
		}
	})
	env, port = tcpEnv(plainOnly)
	if got := tcpCheck("a", "a", []int{port}, amqpRun).Run(env); len(got) != 0 {
		t.Fatalf("%+v", got)
	}
}

func TestParseAMQPStartRejectsJunk(t *testing.T) {
	for _, p := range [][]byte{nil, {0, 10, 0, 11}, append([]byte{0, 10, 0, 10, 0, 9}, 0xff, 0xff, 0xff, 0xff)} {
		if _, err := parseAMQPStart(p); err == nil {
			t.Errorf("accepted % x", p)
		}
	}
}

func FuzzParseAMQPStart(f *testing.F) {
	f.Add(amqpStartPayload("PLAIN"))
	f.Fuzz(func(t *testing.T, b []byte) { parseAMQPStart(b) })
}

func FuzzCQLSupported(f *testing.F) {
	f.Add([]byte{0, 1, 0, 1, 'x', 0, 1, 0, 1, 'y'})
	f.Fuzz(func(t *testing.T, b []byte) { cqlSupported(b) })
}

func TestAMQPRunsOnServiceName(t *testing.T) {
	env, port := tcpEnv(amqpServer(t, "ANONYMOUS PLAIN", true))
	env.Services[0].Name = "amqp"
	var c Check
	for _, x := range protoChecks() {
		if x.ID == "amqp-anonymous" {
			c = x
		}
	}
	if c.Needs(env) != "" || len(c.Run(env)) != 1 {
		t.Fatalf("an amqp service on port %d was not checked: %s", port, c.Needs(env))
	}
	env.Services[0].Name = "http"
	if c.Needs(env) == "" {
		t.Fatal("a non-AMQP service on a random port must not be probed")
	}
}
