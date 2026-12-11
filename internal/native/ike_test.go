package native

import (
	"encoding/binary"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

// ikeTestReply answers a request (whose cookie it echoes) with either an aggressive-mode reply carrying HASH_R or an
// informational NO_PROPOSAL_CHOSEN.
func ikeTestReply(req []byte, accept bool) []byte {
	hdr := make([]byte, 28)
	copy(hdr, req[:8])
	copy(hdr[8:16], "RESPONDR")
	hdr[17] = 0x10
	var body []byte
	if accept {
		attrs := append(append(ikeAttr(1, 7), ikeAttr(14, 128)...), ikeAttr(2, 2)...)
		transform := ikePayload(0, append([]byte{1, 1, 0, 0}, attrs...))
		proposal := ikePayload(0, append([]byte{1, 1, 0, 1}, transform...))
		body = append(body, ikePayload(ikePayloadKE, append([]byte{0, 0, 0, 1, 0, 0, 0, 1}, proposal...))...)
		body = append(body, ikePayload(ikePayloadNonce, make([]byte, 128))...)
		body = append(body, ikePayload(ikePayloadID, make([]byte, 20))...)
		body = append(body, ikePayload(ikePayloadHash, []byte{1, 0, 0, 0, 10, 0, 0, 1})...)
		body = append(body, ikePayload(ikePayloadVID, make([]byte, 20))...)
		body = append(body, ikePayload(0, make([]byte, 20))...) // the hash
		hdr[16], hdr[18] = ikePayloadSA, ikeExchAggressive
	} else {
		n := []byte{0, 0, 0, 1, 1, 0, 0, 14} // DOI, protocol, SPI size, type NO_PROPOSAL_CHOSEN
		body = ikePayload(0, n)
		hdr[16], hdr[18] = ikePayloadNotify, ikeExchInfo
	}
	binary.BigEndian.PutUint32(hdr[24:], uint32(28+len(body)))
	return append(hdr, body...)
}

// groupOf reads the DH group attribute of the first transform of a request.
func groupOf(req []byte) uint16 {
	a := req[28+8+4+4+8:]
	for len(a) >= 4 {
		if binary.BigEndian.Uint16(a)&0x7FFF == 4 {
			return binary.BigEndian.Uint16(a[2:])
		}
		a = a[4:]
	}
	return 0
}

func TestIKEAggressivePSK(t *testing.T) {
	var mu sync.Mutex
	var groups []uint16
	port := serveUDP(t, func(req []byte) []byte {
		g := groupOf(req)
		mu.Lock()
		groups = append(groups, g)
		mu.Unlock()
		if req[18] != ikeExchAggressive || binary.BigEndian.Uint32(req[24:]) != uint32(len(req)) {
			t.Errorf("malformed request")
		}
		return ikeTestReply(req, g == 14) // only modp2048 is configured
	})
	got := ikeRunPort(&Env{Address: "127.0.0.1"}, port)
	if len(got) != 1 || !strings.Contains(got[0].Evidence, "group 14") || !strings.Contains(got[0].Evidence, "AES-128/SHA1") ||
		!strings.Contains(got[0].Evidence, "refused first: group 2 (notify 14)") || got[0].CVEs[0] != "CVE-2002-1623" {
		t.Fatalf("%+v", got)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(groups) != 2 || groups[0] != 2 || groups[1] != 14 {
		t.Errorf("groups tried: %v", groups)
	}
}

func TestIKEMainModeOnlyGatewayIsClean(t *testing.T) {
	var n atomic.Int32
	port := serveUDP(t, func(req []byte) []byte { n.Add(1); return ikeTestReply(req, false) })
	if got := ikeRunPort(&Env{Address: "127.0.0.1"}, port); len(got) != 0 {
		t.Fatalf("%+v", got)
	}
	if n.Load() != int32(len(ikeGroups)) {
		t.Errorf("want one request per group, got %d", n.Load())
	}
	// Junk, and a reply to someone else's cookie, are not IKE answers.
	junk := serveUDP(t, func([]byte) []byte { return []byte("hello") })
	if got := ikeRunPort(&Env{Address: "127.0.0.1"}, junk); len(got) != 0 {
		t.Fatalf("%+v", got)
	}
	other := serveUDP(t, func(req []byte) []byte { r := ikeTestReply(req, true); r[0] ^= 0xff; return r })
	if got := ikeRunPort(&Env{Address: "127.0.0.1"}, other); len(got) != 0 {
		t.Fatalf("foreign cookie accepted: %+v", got)
	}
}

func FuzzParseIKE(f *testing.F) {
	cookie := []byte("COOKIE00")
	req := ikeAggressiveRequest(cookie, 2, 128)
	f.Add(ikeTestReply(req, true))
	f.Add(ikeTestReply(req, false))
	f.Fuzz(func(t *testing.T, b []byte) { parseIKE(b, cookie) })
}
