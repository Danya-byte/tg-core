package main

// MTProto test client for tg-native. Supports plain dd and fake-TLS ee.
// Sends a real req_pq_multi and checks for resPQ from the data center routed
// through the web gateway, proving the full pipe.

import (
	"bufio"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	crand "crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"time"
)

func ctr(key, iv []byte) cipher.Stream {
	b, err := aes.NewCipher(key)
	if err != nil {
		panic(err)
	}
	return cipher.NewCTR(b, iv)
}
func sha(prekey, secret []byte) []byte {
	h := sha256.New()
	h.Write(prekey)
	h.Write(secret)
	return h.Sum(nil)
}
func hmac256(key, data []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write(data)
	return m.Sum(nil)
}
func reverse(b []byte) []byte {
	o := make([]byte, len(b))
	for i := range b {
		o[len(b)-1-i] = b[i]
	}
	return o
}
func wrapApp(data []byte) []byte {
	out := []byte{}
	for off := 0; off < len(data); off += 16384 {
		end := off + 16384
		if end > len(data) {
			end = len(data)
		}
		c := data[off:end]
		out = append(out, 0x17, 0x03, 0x03, byte(len(c)>>8), byte(len(c)))
		out = append(out, c...)
	}
	return out
}

func buildClientHello(secret []byte) []byte {
	hs := []byte{0x01, 0, 0, 0, 0x03, 0x03}
	hs = append(hs, make([]byte, 32)...) // random
	sid := make([]byte, 32)
	crand.Read(sid)
	hs = append(hs, 0x20)
	hs = append(hs, sid...)
	hs = append(hs, 0x00, 0x02, 0x13, 0x01) // cipher suites
	hs = append(hs, 0x01, 0x00)             // compression
	hs = append(hs, 0x00, 0x00)             // extensions
	hlen := len(hs) - 4
	hs[1], hs[2], hs[3] = byte(hlen>>16), byte(hlen>>8), byte(hlen)
	rec := []byte{0x16, 0x03, 0x01, byte(len(hs) >> 8), byte(len(hs))}
	rec = append(rec, hs...)
	mac := hmac256(secret, rec)
	cr := make([]byte, 32)
	copy(cr, mac[:28])
	var tsb [4]byte
	binary.LittleEndian.PutUint32(tsb[:], uint32(time.Now().Unix()))
	for i := 0; i < 4; i++ {
		cr[28+i] = tsb[i] ^ mac[28+i]
	}
	copy(rec[11:43], cr)
	return rec
}

func readRecord(r *bufio.Reader) (byte, []byte, error) {
	hdr := make([]byte, 5)
	if _, err := io.ReadFull(r, hdr); err != nil {
		return 0, nil, err
	}
	n := int(hdr[3])<<8 | int(hdr[4])
	body := make([]byte, n)
	if _, err := io.ReadFull(r, body); err != nil {
		return 0, nil, err
	}
	return hdr[0], body, nil
}

func main() {
	addr := flag.String("addr", "127.0.0.1:2443", "tg-native address")
	secretHex := flag.String("secret", "", "proxy secret (32 hex)")
	dc := flag.Int("dc", 2, "data center")
	useTLS := flag.Bool("tls", false, "use fake-TLS (ee)")
	flag.Parse()

	secret, err := hex.DecodeString(*secretHex)
	if err != nil || len(secret) != 16 {
		fmt.Println("need -secret <32 hex>")
		os.Exit(1)
	}

	init := make([]byte, 64)
	for {
		crand.Read(init)
		if init[0] == 0xef {
			continue
		}
		if init[4] == 0 && init[5] == 0 && init[6] == 0 && init[7] == 0 {
			continue
		}
		break
	}
	decKey := sha(init[8:40], secret)
	ks := make([]byte, 64)
	ctr(decKey, init[40:56]).XORKeyStream(ks, make([]byte, 64))
	tail := make([]byte, 8)
	copy(tail[0:4], []byte{0xee, 0xee, 0xee, 0xee})
	binary.LittleEndian.PutUint16(tail[4:6], uint16(int16(*dc)))
	crand.Read(tail[6:8])
	for i := 0; i < 8; i++ {
		init[56+i] = tail[i] ^ ks[56+i]
	}

	encStream := ctr(sha(init[8:40], secret), append([]byte(nil), init[40:56]...))
	encStream.XORKeyStream(make([]byte, 64), make([]byte, 64))
	rev := reverse(init[8:56])
	decStream := ctr(sha(rev[:32], secret), append([]byte(nil), rev[32:48]...))

	conn, err := net.DialTimeout("tcp", *addr, 8*time.Second)
	if err != nil {
		fmt.Println("dial:", err)
		os.Exit(1)
	}
	defer conn.Close()
	br := bufio.NewReader(conn)

	mode := "dd"
	if *useTLS {
		mode = "ee/fake-TLS"
		conn.Write(buildClientHello(secret))
		// consume the proxy's ServerHello: handshake(0x16) + CCS(0x14) + appdata(0x17)
		for i := 0; i < 3; i++ {
			if _, _, err := readRecord(br); err != nil {
				fmt.Println("FAIL: bad ServerHello:", err)
				os.Exit(1)
			}
		}
	}

	send := func(b []byte) error {
		if *useTLS {
			_, e := conn.Write(wrapApp(b))
			return e
		}
		_, e := conn.Write(b)
		return e
	}

	if err := send(init); err != nil {
		fmt.Println("send init:", err)
		os.Exit(1)
	}

	nonce := make([]byte, 16)
	crand.Read(nonce)
	payload := append([]byte{0xf1, 0x8e, 0x7e, 0xbe}, nonce...)
	msg := make([]byte, 8) // auth_key_id = 0
	msgID := make([]byte, 8)
	binary.LittleEndian.PutUint64(msgID, uint64(time.Now().Unix())<<32)
	msg = append(msg, msgID...)
	mlen := make([]byte, 4)
	binary.LittleEndian.PutUint32(mlen, uint32(len(payload)))
	msg = append(append(msg, mlen...), payload...)
	frame := make([]byte, 4+len(msg))
	binary.LittleEndian.PutUint32(frame[:4], uint32(len(msg)))
	copy(frame[4:], msg)
	enc := make([]byte, len(frame))
	encStream.XORKeyStream(enc, frame)
	if err := send(enc); err != nil {
		fmt.Println("send req_pq:", err)
		os.Exit(1)
	}
	fmt.Printf("[%s] sent req_pq_multi to DC%d, waiting for resPQ...\n", mode, *dc)

	conn.SetReadDeadline(time.Now().Add(8 * time.Second))
	plainAll := make([]byte, 0, 4096)
	total := 0

	consume := func(data []byte) bool {
		total += len(data)
		dec := make([]byte, len(data))
		decStream.XORKeyStream(dec, data)
		plainAll = append(plainAll, dec...)
		if idx := indexOf(plainAll, []byte{0x63, 0x24, 0x16, 0x05}); idx >= 0 {
			fmt.Printf("SUCCESS: got resPQ from DC%d (%d bytes down). End-to-end pipe works.\n", *dc, total)
			fmt.Printf("  resPQ head: %s\n", hex.EncodeToString(plainAll[maxInt(0, idx-12):minInt(len(plainAll), idx+24)]))
			return true
		}
		return false
	}

	if *useTLS {
		for {
			rtype, body, err := readRecord(br)
			if err != nil {
				break
			}
			if rtype != 0x17 {
				continue
			}
			if consume(body) {
				return
			}
		}
	} else {
		buf := make([]byte, 65536)
		for {
			n, err := br.Read(buf)
			if n > 0 && consume(buf[:n]) {
				return
			}
			if err != nil {
				break
			}
		}
	}
	if total == 0 {
		fmt.Println("FAIL: no response")
	} else {
		fmt.Printf("got %d bytes but no resPQ; head: %s\n", total, hex.EncodeToString(plainAll[:minInt(64, len(plainAll))]))
	}
}

func indexOf(h, n []byte) int {
	for i := 0; i+len(n) <= len(h); i++ {
		if string(h[i:i+len(n)]) == string(n) {
			return i
		}
	}
	return -1
}
func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}
