package main

// Minimal WebSocket client for Telegram's web gateway (GET /apiws). Connects TCP
// to a specific Telegram IP, does TLS with a chosen SNI, upgrades to WebSocket,
// and exchanges MTProto packets as masked binary frames.

import (
	"bufio"
	crand "crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"time"

	utls "github.com/refraction-networking/utls"
)

const (
	opBinary = 0x2
	opClose  = 0x8
	opPing   = 0x9
	opPong   = 0xA
)

var errWSClosed = errors.New("ws closed")

type wsConn struct {
	conn   io.ReadWriteCloser
	br     *bufio.Reader
	wmu    sync.Mutex
	closed bool
}

func randBytes(n int) []byte {
	b := make([]byte, n)
	crand.Read(b)
	return b
}

func xorMask(data, mask []byte) []byte {
	out := make([]byte, len(data))
	for i := range data {
		out[i] = data[i] ^ mask[i&3]
	}
	return out
}

// userSpec reproduces the captured browser ClientHello exactly (JA3/JA4 match,
// no GREASE — the local AV/TLS-MITM normalizes browsers to this). Offers ALPN
// h2,http/1.1 like a browser; the gateway picks h2 -> WS-over-h2 (see h2ws.go).
func userSpec() *utls.ClientHelloSpec {
	return &utls.ClientHelloSpec{
		CipherSuites: []uint16{
			utls.TLS_AES_128_GCM_SHA256, utls.TLS_AES_256_GCM_SHA384, utls.TLS_CHACHA20_POLY1305_SHA256,
			utls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, utls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			utls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, utls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			utls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305, utls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305,
			utls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA, utls.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA,
			utls.TLS_RSA_WITH_AES_128_GCM_SHA256, utls.TLS_RSA_WITH_AES_256_GCM_SHA384,
			utls.TLS_RSA_WITH_AES_128_CBC_SHA, utls.TLS_RSA_WITH_AES_256_CBC_SHA,
		},
		CompressionMethods: []byte{0x00},
		Extensions: []utls.TLSExtension{
			&utls.RenegotiationInfoExtension{Renegotiation: utls.RenegotiateOnceAsClient},
			&utls.SNIExtension{},
			&utls.SupportedPointsExtension{SupportedPoints: []byte{0, 1, 2}},
			&utls.SupportedCurvesExtension{Curves: []utls.CurveID{utls.X25519, utls.CurveP256, utls.CurveP384}},
			&utls.SessionTicketExtension{},
			&utls.StatusRequestExtension{},
			// Telegram's apiws gateway has no RFC 8441 (no h2 WebSocket), so real
			// browsers also use http/1.1 for this WebSocket -> matching ALPN here.
			&utls.ALPNExtension{AlpnProtocols: []string{"http/1.1"}},
			&utls.SCTExtension{},
			&utls.ExtendedMasterSecretExtension{},
			&utls.SignatureAlgorithmsExtension{SupportedSignatureAlgorithms: []utls.SignatureScheme{
				utls.ECDSAWithP256AndSHA256, utls.PSSWithSHA256, utls.PKCS1WithSHA256,
				utls.ECDSAWithP384AndSHA384, utls.PSSWithSHA384, utls.PKCS1WithSHA384,
				utls.PSSWithSHA512, utls.PKCS1WithSHA512,
			}},
			&utls.SupportedVersionsExtension{Versions: []uint16{utls.VersionTLS13, utls.VersionTLS12}},
			&utls.PSKKeyExchangeModesExtension{Modes: []uint8{utls.PskModeDHE}},
			&utls.KeyShareExtension{KeyShares: []utls.KeyShare{{Group: utls.X25519}}},
			&utls.UtlsPaddingExtension{GetPaddingLen: utls.BoringPaddingStyle},
		},
	}
}

// wsConnect dials targetIP:443, TLS with the given SNI, then upgrades GET path.
func wsConnect(targetIP, sni, host, path string, timeout time.Duration) (*wsConn, error) {
	d := net.Dialer{Timeout: timeout}
	raw, err := d.Dial("tcp", net.JoinHostPort(targetIP, "443"))
	if err != nil {
		return nil, err
	}
	if tcp, ok := raw.(*net.TCPConn); ok {
		tcp.SetNoDelay(true)
		tcp.SetReadBuffer(socketBufSize)
		tcp.SetWriteBuffer(socketBufSize)
	}
	// Browser-faithful (Chrome) TLS ClientHello via uTLS, so the handshake
	// fingerprint matches real browsers hitting web.telegram.org on the shared
	// whitelisted IP, instead of Go's distinctive stdlib JA3/JA4. ALPN is narrowed
	// to http/1.1 because /apiws is a WebSocket-over-HTTP/1.1 endpoint and the
	// gateway otherwise negotiates h2 (which breaks the WS upgrade).
	tconn := utls.UClient(raw, &utls.Config{
		ServerName:         sni,
		InsecureSkipVerify: true,
	}, utls.HelloCustom)
	if tconn.ApplyPreset(clientSpec()) != nil {
		raw.Close()
		return nil, errors.New("utls preset failed")
	}
	tconn.SetDeadline(time.Now().Add(timeout))
	if err := tconn.Handshake(); err != nil {
		raw.Close()
		return nil, err
	}
	vlog("ws: %s tls=0x%04x alpn=%q", sni, tconn.ConnectionState().Version, tconn.ConnectionState().NegotiatedProtocol)

	// Browser-faithful path: the gateway negotiates h2 -> WebSocket-over-HTTP/2.
	if tconn.ConnectionState().NegotiatedProtocol == "h2" {
		tconn.SetDeadline(time.Time{})
		st, herr := h2WSConnect(tconn, host, path)
		if herr != nil {
			raw.Close()
			return nil, herr
		}
		return &wsConn{conn: st, br: bufio.NewReaderSize(st, 1<<16)}, nil
	}

	key := base64.StdEncoding.EncodeToString(randBytes(16))
	// Browser-faithful WS upgrade (mimics a real Chrome connecting to
	// web.telegram.org on the shared whitelisted IP). permessage-deflate is
	// intentionally NOT advertised since we don't implement it.
	req := "GET " + path + " HTTP/1.1\r\n" +
		"Host: " + host + "\r\n" +
		"Connection: Upgrade\r\n" +
		"Pragma: no-cache\r\n" +
		"Cache-Control: no-cache\r\n" +
		"User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36\r\n" +
		"Upgrade: websocket\r\n" +
		"Origin: https://web.telegram.org\r\n" +
		"Sec-WebSocket-Version: 13\r\n" +
		"Accept-Encoding: gzip, deflate, br, zstd\r\n" +
		"Accept-Language: en-US,en;q=0.9\r\n" +
		"Sec-WebSocket-Key: " + key + "\r\n" +
		"Sec-WebSocket-Protocol: binary\r\n\r\n"
	if _, err := tconn.Write([]byte(req)); err != nil {
		raw.Close()
		return nil, err
	}

	br := bufio.NewReaderSize(tconn, 1<<16)
	statusLine, err := br.ReadString('\n')
	if err != nil {
		raw.Close()
		return nil, err
	}
	if !strings.Contains(statusLine, " 101") {
		raw.Close()
		return nil, errors.New("ws upgrade failed: " + strings.TrimSpace(statusLine))
	}
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			raw.Close()
			return nil, err
		}
		if line == "\r\n" || line == "\n" {
			break
		}
	}
	tconn.SetDeadline(time.Time{})
	return &wsConn{conn: tconn, br: br}, nil
}

func (w *wsConn) writeFrame(opcode byte, data []byte) error {
	w.wmu.Lock()
	defer w.wmu.Unlock()
	if w.closed {
		return errWSClosed
	}
	n := len(data)
	hdr := make([]byte, 0, 14)
	hdr = append(hdr, 0x80|opcode)
	mask := randBytes(4)
	switch {
	case n < 126:
		hdr = append(hdr, 0x80|byte(n))
	case n < 65536:
		hdr = append(hdr, 0x80|126, byte(n>>8), byte(n))
	default:
		var ext [8]byte
		binary.BigEndian.PutUint64(ext[:], uint64(n))
		hdr = append(hdr, 0x80|127)
		hdr = append(hdr, ext[:]...)
	}
	hdr = append(hdr, mask...)
	if _, err := w.conn.Write(hdr); err != nil {
		return err
	}
	if n == 0 {
		return nil
	}
	_, err := w.conn.Write(xorMask(data, mask))
	return err
}

func (w *wsConn) send(data []byte) error { return w.writeFrame(opBinary, data) }

// wsConnectRace dials all domains concurrently (same target IP) and returns the
// first successful WebSocket upgrade, cancelling the rest. Kills the multi-second
// stall when one gateway hostname is slow to answer.
func wsConnectRace(targetIP string, domains []string, path string, timeout time.Duration) (*wsConn, string, error) {
	type res struct {
		ws     *wsConn
		domain string
		err    error
	}
	ch := make(chan res, len(domains))
	for _, d := range domains {
		go func(d string) {
			ws, err := wsConnect(targetIP, d, d, path, timeout)
			ch <- res{ws, d, err}
		}(d)
	}
	var lastErr error
	for i := 0; i < len(domains); i++ {
		r := <-ch
		if r.err == nil {
			remaining := len(domains) - i - 1
			go func(n int) {
				for j := 0; j < n; j++ {
					if rr := <-ch; rr.ws != nil {
						rr.ws.close()
					}
				}
			}(remaining)
			return r.ws, r.domain, nil
		}
		lastErr = r.err
	}
	return nil, "", lastErr
}

// recv returns the next data frame payload, or (nil, errWSClosed/err) on close.
func (w *wsConn) recv() ([]byte, error) {
	for {
		op, payload, err := w.readFrame()
		if err != nil {
			return nil, err
		}
		switch op {
		case opClose:
			trunc := payload
			if len(trunc) > 2 {
				trunc = trunc[:2]
			}
			w.writeFrame(opClose, trunc)
			return nil, errWSClosed
		case opPing:
			w.writeFrame(opPong, payload)
		case opPong:
			// ignore
		case 0x1, opBinary:
			return payload, nil
		}
	}
}

func (w *wsConn) readFrame() (byte, []byte, error) {
	h := make([]byte, 2)
	if _, err := io.ReadFull(w.br, h); err != nil {
		return 0, nil, err
	}
	opcode := h[0] & 0x0f
	masked := h[1]&0x80 != 0
	length := int(h[1] & 0x7f)
	if length == 126 {
		b := make([]byte, 2)
		if _, err := io.ReadFull(w.br, b); err != nil {
			return 0, nil, err
		}
		length = int(binary.BigEndian.Uint16(b))
	} else if length == 127 {
		b := make([]byte, 8)
		if _, err := io.ReadFull(w.br, b); err != nil {
			return 0, nil, err
		}
		length = int(binary.BigEndian.Uint64(b))
	}
	var mask []byte
	if masked {
		mask = make([]byte, 4)
		if _, err := io.ReadFull(w.br, mask); err != nil {
			return 0, nil, err
		}
	}
	payload := make([]byte, length)
	if _, err := io.ReadFull(w.br, payload); err != nil {
		return 0, nil, err
	}
	if masked {
		payload = xorMask(payload, mask)
	}
	return opcode, payload, nil
}

func (w *wsConn) close() {
	w.wmu.Lock()
	if w.closed {
		w.wmu.Unlock()
		return
	}
	w.closed = true
	w.wmu.Unlock()
	w.conn.Close()
}
