package native

import (
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"strings"
)

// ---- IKEv1 aggressive mode with pre-shared key ----
//
// In aggressive mode the responder sends, in its first reply, a hash keyed with the pre-shared key (HASH_R). An
// attacker who captures it can guess the PSK offline (ike-scan + psk-crack). The probe is the request `ike-scan -A`
// sends: one aggressive-mode packet offering PSK authentication with common ciphers, for one Diffie-Hellman group at a
// time. The reply is read and nothing more is sent; the responder drops the half-open exchange after its timeout. The
// hash itself is never stored, only its length.

const (
	ikePayloadSA     = 1
	ikePayloadKE     = 4
	ikePayloadID     = 5
	ikePayloadHash   = 8
	ikePayloadNotify = 11
	ikePayloadNonce  = 10
	ikePayloadVID    = 13

	ikeExchAggressive = 4
	ikeExchInfo       = 5
)

// ikeGroups are the DH groups tried, most common first, with their public value sizes.
var ikeGroups = []struct {
	id   uint16
	size int
	name string
}{{2, 128, "modp1024"}, {14, 256, "modp2048"}, {5, 192, "modp1536"}}

var ikeEncNames = map[uint16]string{1: "DES", 5: "3DES", 7: "AES"}
var ikeHashNames = map[uint16]string{1: "MD5", 2: "SHA1", 4: "SHA2-256"}

func ikePayload(next byte, body []byte) []byte {
	h := []byte{next, 0, 0, 0}
	binary.BigEndian.PutUint16(h[2:], uint16(4+len(body)))
	return append(h, body...)
}

func ikeAttr(typ, val uint16) []byte {
	return []byte{0x80 | byte(typ>>8), byte(typ), byte(val >> 8), byte(val)}
}

// ikeAggressiveRequest builds the packet for one DH group. cookie is the 8-byte initiator cookie.
func ikeAggressiveRequest(cookie []byte, group uint16, keSize int) []byte {
	type tf struct{ enc, keyLen, hash uint16 }
	tfs := []tf{{7, 128, 2}, {7, 256, 2}, {5, 0, 2}, {5, 0, 1}, {1, 0, 2}, {1, 0, 1}, {7, 128, 4}}
	var transforms []byte
	for i, t := range tfs {
		attrs := ikeAttr(1, t.enc)
		if t.keyLen > 0 {
			attrs = append(attrs, ikeAttr(14, t.keyLen)...)
		}
		attrs = append(attrs, ikeAttr(2, t.hash)...)
		attrs = append(attrs, ikeAttr(3, 1)...)     // auth: pre-shared key
		attrs = append(attrs, ikeAttr(4, group)...) // DH group
		attrs = append(attrs, ikeAttr(11, 1)...)    // life type: seconds
		attrs = append(attrs, ikeAttr(12, 28800)...)
		next := byte(3) // another transform follows
		if i == len(tfs)-1 {
			next = 0
		}
		transforms = append(transforms, ikePayload(next, append([]byte{byte(i + 1), 1, 0, 0}, attrs...))...)
	}
	proposal := ikePayload(0, append([]byte{1, 1, 0, byte(len(tfs))}, transforms...))   // #1, ISAKMP, no SPI
	sa := ikePayload(ikePayloadKE, append([]byte{0, 0, 0, 1, 0, 0, 0, 1}, proposal...)) // DOI IPsec, situation identity-only
	ke := make([]byte, keSize)
	_, _ = rand.Read(ke)
	ke[0] |= 0x40 // a public value well inside (1, p-1)
	nonce := make([]byte, 20)
	_, _ = rand.Read(nonce)
	id := append([]byte{3, 0, 0, 0}, "babylon@scanner.invalid"...) // ID_USER_FQDN
	body := append(append(append(sa, ikePayload(ikePayloadNonce, ke)...), ikePayload(ikePayloadID, nonce)...), ikePayload(0, id)...)
	hdr := make([]byte, 28)
	copy(hdr, cookie)
	hdr[16], hdr[17], hdr[18] = ikePayloadSA, 0x10, ikeExchAggressive
	binary.BigEndian.PutUint32(hdr[24:], uint32(28+len(body)))
	return append(hdr, body...)
}

type ikeReply struct {
	exchange  byte
	payloads  []byte // payload types in order
	hashLen   int
	notify    uint16 // notify message type, if any
	enc, hash uint16 // the accepted transform
	keyLen    uint16
	vendorIDs int
}

// parseIKE reads a reply for our cookie.
func parseIKE(b, cookie []byte) (ikeReply, error) {
	var r ikeReply
	if len(b) < 28 || string(b[:8]) != string(cookie) {
		return r, fmt.Errorf("not a reply to our request")
	}
	if b[17]>>4 != 1 {
		return r, fmt.Errorf("not IKEv1")
	}
	r.exchange = b[18]
	next, off := b[16], 28
	for next != 0 && len(r.payloads) < 32 {
		if off+4 > len(b) {
			return r, fmt.Errorf("truncated payload")
		}
		plen := int(binary.BigEndian.Uint16(b[off+2:]))
		if plen < 4 || off+plen > len(b) {
			return r, fmt.Errorf("bad payload length")
		}
		body := b[off+4 : off+plen]
		r.payloads = append(r.payloads, next)
		switch next {
		case ikePayloadHash:
			r.hashLen = len(body)
		case ikePayloadVID:
			r.vendorIDs++
		case ikePayloadNotify:
			if len(body) >= 8 {
				r.notify = binary.BigEndian.Uint16(body[6:])
			}
		case ikePayloadSA:
			r.readTransform(body)
		}
		next, off = b[off], off+plen
	}
	return r, nil
}

// readTransform picks the chosen transform's cipher and hash out of the responder's SA payload.
func (r *ikeReply) readTransform(sa []byte) {
	if len(sa) < 8+4+4+4+4 {
		return
	}
	t := sa[8+4+4:] // DOI, situation, proposal header, proposal fields
	if len(t) < 8 {
		return
	}
	tlen := int(binary.BigEndian.Uint16(t[2:]))
	if tlen < 8 || tlen > len(t) {
		return
	}
	attrs := t[8:tlen]
	for len(attrs) >= 4 {
		typ, val := binary.BigEndian.Uint16(attrs), binary.BigEndian.Uint16(attrs[2:])
		if typ&0x8000 == 0 { // variable-length attribute
			n := 4 + int(val)
			if n > len(attrs) {
				return
			}
			attrs = attrs[n:]
			continue
		}
		switch typ & 0x7FFF {
		case 1:
			r.enc = val
		case 2:
			r.hash = val
		case 14:
			r.keyLen = val
		}
		attrs = attrs[4:]
	}
}

func (r ikeReply) has(p byte) bool {
	for _, x := range r.payloads {
		if x == p {
			return true
		}
	}
	return false
}

func (r ikeReply) transform() string {
	enc := ikeEncNames[r.enc]
	if enc == "" {
		enc = fmt.Sprintf("enc %d", r.enc)
	}
	if r.keyLen > 0 {
		enc = fmt.Sprintf("%s-%d", enc, r.keyLen)
	}
	h := ikeHashNames[r.hash]
	if h == "" {
		h = fmt.Sprintf("hash %d", r.hash)
	}
	return enc + "/" + h
}

func ikeRun(e *Env) []Finding { return ikeRunPort(e, 500) }

func ikeRunPort(e *Env, port int) []Finding {
	var tried []string
	for _, g := range ikeGroups {
		cookie := make([]byte, 8)
		_, _ = rand.Read(cookie)
		b, err := udpExchange(e.Address, port, ikeAggressiveRequest(cookie, g.id, g.size))
		if err != nil {
			return nil // nothing answers on this port: no IKE responder, stop
		}
		r, err := parseIKE(b, cookie)
		if err != nil {
			return nil
		}
		if r.exchange == ikeExchAggressive && r.has(ikePayloadSA) && r.has(ikePayloadHash) && r.hashLen > 0 {
			ev := fmt.Sprintf("aggressive-mode request with pre-shared-key authentication, DH group %d (%s) -> aggressive-mode reply with SA, key exchange, nonce, ID and a %d-byte HASH_R; accepted transform %s",
				g.id, g.name, r.hashLen, r.transform())
			if len(tried) > 0 {
				ev += "; refused first: " + strings.Join(tried, ", ")
			}
			return []Finding{{Port: 500, Proto: "udp", Title: "IKE Version 1 Aggressive Mode with Pre-Shared Key", Severity: "medium",
				CVEs: []string{"CVE-2002-1623"}, CWEs: []string{"CWE-327"},
				Synopsis:    "The VPN gateway answers IKEv1 aggressive-mode requests that use a pre-shared key.",
				Description: "In IKEv1 aggressive mode the gateway sends a hash derived from the pre-shared key before the client has authenticated. Anyone who can reach the gateway can collect that hash and guess the key offline; a weak or shared group key then gives VPN access. The probe stopped after the first reply and did not keep the hash.",
				Remediation: "Disable aggressive mode, or move the tunnel to IKEv2 or to certificate authentication. If aggressive mode with a PSK must stay, use a long random key per peer.",
				Evidence:    ev}}
		}
		tried = append(tried, fmt.Sprintf("group %d (notify %d)", g.id, r.notify))
	}
	return nil
}
