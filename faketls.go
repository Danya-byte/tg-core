package main

// Fake-TLS (ee-secret) support: lets remote clients reach the proxy over a
// connection that looks like a real TLS session, so RU TSPU does not detect the
// MTProto/MTProxy on the client->proxy hop. Ported from tg-ws-proxy/fake_tls.py.

import (
	"bufio"
	"crypto/hmac"
	crand "crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"io"
	"net"
	"time"
)

const (
	tlsRecordHandshake = 0x16
	tlsRecordCCS       = 0x14
	tlsRecordAppData   = 0x17
	tlsAppDataMax      = 16384
	tsTolerance        = 120
)

// 127-byte ServerHello (record header + ServerHello) template; random@11,
// session_id@44, key_share pubkey@89.
var serverHelloTemplate = func() []byte {
	b := []byte{0x16, 0x03, 0x03, 0x00, 0x7a, 0x02, 0x00, 0x00, 0x76, 0x03, 0x03}
	b = append(b, make([]byte, 32)...) // random
	b = append(b, 0x20)
	b = append(b, make([]byte, 32)...) // session_id
	b = append(b, 0x13, 0x01, 0x00)
	b = append(b, 0x00, 0x2e)
	b = append(b, 0x00, 0x33, 0x00, 0x24, 0x00, 0x1d, 0x00, 0x20)
	b = append(b, make([]byte, 32)...) // pubkey
	b = append(b, 0x00, 0x2b, 0x00, 0x02, 0x03, 0x04)
	return b
}()

func hmacSHA256(key, data []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write(data)
	return m.Sum(nil)
}

// readClientHello reads the whole ClientHello record given its already-consumed
// first byte.
func readClientHello(conn net.Conn, first byte) ([]byte, error) {
	hdr := make([]byte, 5)
	hdr[0] = first
	if _, err := io.ReadFull(conn, hdr[1:]); err != nil {
		return nil, err
	}
	recLen := int(hdr[3])<<8 | int(hdr[4])
	body := make([]byte, recLen)
	if _, err := io.ReadFull(conn, body); err != nil {
		return nil, err
	}
	return append(hdr, body...), nil
}

// verifyClientHello checks the fake-TLS HMAC/timestamp; returns client_random,
// session_id and whether it matched this secret.
func verifyClientHello(data, secret []byte) ([]byte, []byte, bool) {
	if len(data) < 43 || data[0] != tlsRecordHandshake || data[5] != 0x01 {
		return nil, nil, false
	}
	cr := append([]byte(nil), data[11:43]...)
	zeroed := append([]byte(nil), data...)
	for i := 11; i < 43; i++ {
		zeroed[i] = 0
	}
	mac := hmacSHA256(secret, zeroed)
	if !hmac.Equal(mac[:28], cr[:28]) {
		return nil, nil, false
	}
	var tsx [4]byte
	for i := 0; i < 4; i++ {
		tsx[i] = cr[28+i] ^ mac[28+i]
	}
	ts := int64(binary.LittleEndian.Uint32(tsx[:]))
	now := time.Now().Unix()
	if d := now - ts; d > tsTolerance || d < -tsTolerance {
		return nil, nil, false
	}
	sid := make([]byte, 32)
	if len(data) >= 76 && data[43] == 0x20 {
		copy(sid, data[44:76])
	}
	return cr, sid, true
}

func buildServerHello(secret, clientRandom, sessionID []byte) []byte {
	sh := append([]byte(nil), serverHelloTemplate...)
	copy(sh[44:76], sessionID)
	pub := make([]byte, 32)
	crand.Read(pub)
	copy(sh[89:121], pub)

	ccs := []byte{0x14, 0x03, 0x03, 0x00, 0x01, 0x01}

	var szb [2]byte
	crand.Read(szb[:])
	encSize := 1900 + int(binary.BigEndian.Uint16(szb[:])%201)
	enc := make([]byte, encSize)
	crand.Read(enc)
	appRec := append([]byte{0x17, 0x03, 0x03, byte(encSize >> 8), byte(encSize)}, enc...)

	resp := append(append(append([]byte(nil), sh...), ccs...), appRec...)
	sr := hmacSHA256(secret, append(append([]byte(nil), clientRandom...), resp...))
	copy(resp[11:43], sr)
	return resp
}

// fakeTLSStream wraps a net.Conn, framing all I/O as TLS application-data records.
type fakeTLSStream struct {
	conn net.Conn
	br   *bufio.Reader
	rbuf []byte
}

func newFakeTLSStream(conn net.Conn) *fakeTLSStream {
	return &fakeTLSStream{conn: conn, br: bufio.NewReaderSize(conn, 1<<16)}
}

func (s *fakeTLSStream) fill() error {
	for {
		hdr := make([]byte, 5)
		if _, err := io.ReadFull(s.br, hdr); err != nil {
			return err
		}
		rtype := hdr[0]
		recLen := int(hdr[3])<<8 | int(hdr[4])
		if rtype == tlsRecordCCS {
			if recLen > 0 {
				if _, err := io.CopyN(io.Discard, s.br, int64(recLen)); err != nil {
					return err
				}
			}
			continue
		}
		if rtype != tlsRecordAppData {
			return io.EOF
		}
		if recLen == 0 {
			continue
		}
		buf := make([]byte, recLen)
		if _, err := io.ReadFull(s.br, buf); err != nil {
			return err
		}
		s.rbuf = append(s.rbuf, buf...)
		return nil
	}
}

func (s *fakeTLSStream) Read(p []byte) (int, error) {
	for len(s.rbuf) == 0 {
		if err := s.fill(); err != nil {
			return 0, err
		}
	}
	n := copy(p, s.rbuf)
	s.rbuf = s.rbuf[n:]
	return n, nil
}

func (s *fakeTLSStream) Write(p []byte) (int, error) {
	off := 0
	for off < len(p) {
		end := off + tlsAppDataMax
		if end > len(p) {
			end = len(p)
		}
		chunk := p[off:end]
		hdr := []byte{0x17, 0x03, 0x03, byte(len(chunk) >> 8), byte(len(chunk))}
		if _, err := s.conn.Write(append(hdr, chunk...)); err != nil {
			return off, err
		}
		off = end
	}
	return len(p), nil
}

func (s *fakeTLSStream) Close() error { return s.conn.Close() }

// maskingFallback proxies a non-matching TLS client to a real site so active
// probes see a genuine server. No-op if no masking domain is configured.
func maskingFallback(client net.Conn, hello []byte, domain string) {
	if domain == "" {
		return
	}
	up, err := net.DialTimeout("tcp", net.JoinHostPort(domain, "443"), 10*time.Second)
	if err != nil {
		return
	}
	defer up.Close()
	up.Write(hello)
	go io.Copy(up, client)
	io.Copy(client, up)
}
