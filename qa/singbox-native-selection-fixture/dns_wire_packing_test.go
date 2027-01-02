package transport

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"testing"

	mDNS "github.com/miekg/dns"
)

// Use the actual pinned writer and an independent DNS parser. The peer must
// never trust bytes returned by the writer under test without decoding them.
func TestVentoQATCPDNSWirePacking(t *testing.T) {
	for _, mode := range []string{"plain-query", "compressed-reply", "compressed-multi-reply"} {
		t.Run(mode, func(t *testing.T) {
			q := new(mDNS.Msg)
			q.SetQuestion("same.fixture.invalid.", mDNS.TypeTXT)
			q.Id = 500
			msg := q
			var want int
			if mode != "plain-query" {
				msg = new(mDNS.Msg)
				msg.SetReply(q)
				want = 1
				if mode == "compressed-multi-reply" {
					want = 17
				}
				for i := 0; i < want; i++ {
					msg.Answer = append(msg.Answer, &mDNS.TXT{Hdr: mDNS.RR_Header{Name: q.Question[0].Name, Rrtype: mDNS.TypeTXT, Class: mDNS.ClassINET, Ttl: 1}, Txt: []string{fmt.Sprintf("resolver-witness-%02d", i)}})
				}
				compressed := msg.Copy()
				compressed.Compress = true
				raw, e := compressed.Pack()
				if e != nil || len(raw) >= msg.Len() {
					t.Fatalf("compression fixture invalid: %d %d %v", len(raw), msg.Len(), e)
				}
			}
			wire := new(bytes.Buffer)
			if e := WriteMessage(wire, 601, msg); e != nil {
				t.Fatalf("writer: %v", e)
			}
			raw := wire.Bytes()
			if len(raw) < 2 || int(binary.BigEndian.Uint16(raw[:2])) != len(raw)-2 {
				t.Fatalf("invalid frame length %d", len(raw))
			}
			decoded := new(mDNS.Msg)
			if e := decoded.Unpack(raw[2:]); e != nil {
				t.Fatalf("WIRE_PACKING_PAYLOAD_INVALID: %v", e)
			}
			if decoded.Id != 601 || decoded.Response != (want > 0) || len(decoded.Question) != 1 || decoded.Question[0] != q.Question[0] || len(decoded.Answer) != want {
				t.Fatalf("WIRE_PACKING_PAYLOAD_INVALID: decoded header/question/answer mismatch: %v", decoded)
			}
			for i, rr := range decoded.Answer {
				txt, ok := rr.(*mDNS.TXT)
				if !ok || len(txt.Txt) != 1 || txt.Txt[0] != fmt.Sprintf("resolver-witness-%02d", i) {
					t.Fatalf("WIRE_PACKING_PAYLOAD_INVALID: answer %d %v", i, rr)
				}
			}
			if msg.Id != 500 || msg.Compress {
				t.Fatal("writer mutated caller message")
			}
			fmt.Println("VENTO_QA_DNS_WIRE_PACKING_PASS exact_frame=1 exact_payload=1")
		})
	}
}
