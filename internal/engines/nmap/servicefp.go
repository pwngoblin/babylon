package nmap

import (
	"regexp"
	"strings"

	"babylon/internal/model"
)

// Nmap sends some protocol probes only to the protocol's usual port: its AMQP probe goes to 5672 alone, so a broker on
// any other port comes back "unknown" even though it answered Nmap's generic probes with its protocol header. The
// reply is kept in the service fingerprint (servicefp). A few such replies are unambiguous, and naming the service
// from them lets the protocol checks keyed on the service name run there too.
//
// Only replies that are a complete, fixed protocol header are used, never a loose text match: a reply is matched as
// %r(<probe>,<length>,"<exact bytes>") in Nmap's escaping.
var fingerprintSignatures = []struct {
	name string
	re   *regexp.Regexp
	why  string
}{
	// AMQP brokers answer an unexpected header with the header they speak: 0-9-1 (RabbitMQ 3), 1.0 SASL (RabbitMQ 4),
	// 1.0 plain or TLS.
	{"amqp", regexp.MustCompile(`%r\([A-Za-z0-9]+,8,"AMQP(\\0\\0\\t\\x01|\\x03\\x01\\0\\0|\\0\\x01\\0\\0|\\x02\\x01\\0\\0)"\)`),
		"AMQP protocol header in the reply to Nmap's probes"},
}

// identifyFromFingerprint names an unrecognized service whose fingerprint holds a known protocol header.
func identifyFromFingerprint(s *model.Service, fp string) {
	if fp == "" || (s.Name != "" && s.Name != "unknown") {
		return
	}
	fp = strings.ReplaceAll(fp, "\n", "") // Nmap wraps long fingerprints over lines
	for _, sig := range fingerprintSignatures {
		if sig.re.MatchString(fp) {
			s.Name = sig.name
			if s.ExtraInfo == "" {
				s.ExtraInfo = "identified by Babylon: " + sig.why
			}
			return
		}
	}
}
