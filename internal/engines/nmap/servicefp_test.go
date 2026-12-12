package nmap

import (
	"os"
	"strings"
	"testing"

	"babylon/internal/model"
)

// Real Nmap 7.99 output for RabbitMQ 4.1 published on 12672: Nmap calls it "unknown".
func TestUnknownPortWithAMQPHeaderIsNamedAMQP(t *testing.T) {
	f, err := os.Open("../../../testdata/nmap/amqp-unknown-port.xml")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var got []model.Port
	if _, err := Parse(f, func(h model.Host) error { got = append(got, h.Ports...); return nil }); err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Number != 12672 || got[0].Service.Name != "amqp" || !strings.Contains(got[0].Service.ExtraInfo, "AMQP protocol header") {
		t.Fatalf("%+v", got)
	}
}

func TestFingerprintSignaturesAreStrict(t *testing.T) {
	cases := []struct {
		name, fp, want string
	}{
		{"unknown", `SF:%r(GetRequest,8,"AMQP\0\0\t\x01");`, "amqp"},                                   // RabbitMQ 3
		{"", `SF:%r(NULL,8,"AMQP\0\x01\0\0");`, "amqp"},                                                // AMQP 1.0
		{"unknown", `SF:%r(GetRequest,2A,"HTTP/1\.0\x20200\x20OK\r\n\r\nAMQP\0\0\t\x01");`, "http"}, // header inside other data: not AMQP, but the reply is an HTTP status line
		{"unknown", `SF:%r(GetRequest,8,"AMQPXXXX");`, "unknown"},
		{"http", `SF:%r(GetRequest,8,"AMQP\0\0\t\x01");`, "http"}, // a service Nmap named is never renamed
		{"unknown", "", "unknown"},
	}
	for _, c := range cases {
		s := model.Service{Name: c.name}
		identifyFromFingerprint(&s, c.fp)
		want := c.want
		if want == "" {
			want = c.name
		}
		if s.Name != want {
			t.Errorf("%q / %s: got %q want %q", c.name, c.fp, s.Name, want)
		}
	}
}

// Real fingerprints from the lab's full_unauth scans (Nmap 7.99, light version detection): Cassandra 5.0 on 9042 and
// OWASP Juice Shop on 13000, both left "unknown" by Nmap.
func TestCQLAndHTTPFingerprintsFromTheLab(t *testing.T) {
	cql := `SF-Port9042-TCP:V=7.993%I=2%D=12/12%Time=6B1CAAF2%P=arm-apple-darwin27.0.0%r(GetRequest,71,"\x85\0T\x20\0\0\0\0h\0\0\0\n\0bInvalid\x20or\x20unsupported\x20protocol\x20version\x20\(71\);\x20supported\x20versions\x20are\x20\(3/v3,\x204/v4,\x205/v5,\x206/v6-beta\)")%r(SSLSessionReq,71,"\x85\0\0\0\0\0\0\0h\0\0\0\n\0bInvalid\x20or\x20unsupported\x20protocol\x20version\x20\(22\);\x20supported\x20versions\x20are\x20\(3/v3,\x204/v4,\x205/v5,\x206/v6-beta\)");`
	web := "SF-Port13000-TCP:V=7.993%I=2%D=12/12%Time=6B1CAAF2%P=arm-apple-darwin27.0.0%r(GetRequest,281E,\"HTTP/1\\.1\\x20200\\x20OK\\r\\nAccess-Control-Allow-Origin:\\x20\\*\\r\\nX-Content-Type-Options:\\x20nosniff\\r\\nX-Frame-Options:\\x20SAMEOR\n IGIN\\r\\n\");"
	for _, c := range []struct{ fp, want string }{
		{cql, "cassandra"},
		{web, "http"},
		// a TLS alert is not a CQL frame, even next to text
		{`%r(SSLSessionReq,7,"\x15\x03\x01\0\x02\x02\n")`, "unknown"},
		// HTTP text later in a reply (a banner quoting a URL) is not a status line at the start
		{`%r(GetRequest,20,"220\x20ftp\x20HTTP/1\.1\x20200\x20")`, "unknown"},
		// a status line in the reply to a non-HTTP probe proves nothing about this service
		{`%r(GenericLines,20,"HTTP/1\.1\x20400\x20Bad")`, "unknown"},
	} {
		s := model.Service{Name: "unknown"}
		identifyFromFingerprint(&s, c.fp)
		if s.Name != c.want {
			t.Errorf("%.60s: got %q, want %q", c.fp, s.Name, c.want)
		}
	}
}
