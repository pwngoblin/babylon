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
		{"unknown", `SF:%r(GetRequest,2A,"HTTP/1\.0\x20200\x20OK\r\n\r\nAMQP\0\0\t\x01");`, "unknown"}, // header inside other data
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
