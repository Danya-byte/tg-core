package main

// Minimal HTTP/2 client for WebSocket-over-HTTP/2 (RFC 8441 Extended CONNECT),
// used when the gateway negotiates ALPN h2 (which it does for a browser-faithful
// ClientHello). SETTINGS / WINDOW_UPDATE / pseudo-header order are pinned to the
// captured browser Akamai h2 fingerprint. WebSocket frames ride the stream-1 DATA
// frames, so the existing wsConn framing runs unchanged on top of h2Stream.

import (
	"bufio"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"time"
)

const (
	fData    = 0x0
	fHeaders = 0x1
	fRST     = 0x3
	fSettings = 0x4
	fPing    = 0x6
	fGoaway  = 0x7
	fWindow  = 0x8

	flEndStream  = 0x1
	flAck        = 0x1
	flEndHeaders = 0x4

	h2MaxFrame = 16384
)

var (
	h2Preface    = []byte("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
	errH2Closed  = errors.New("h2 stream closed")
	h2UserAgent  = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36"
)

type h2Stream struct {
	conn net.Conn
	r    *bufio.Reader
	wmu  sync.Mutex

	mu        sync.Mutex
	dataCond  *sync.Cond
	winCond   *sync.Cond
	rbuf      []byte
	closed    bool
	err       error
	streamWin int32
	connWin   int32

	openedCh chan struct{}
	openOnce sync.Once
	doneCh   chan struct{}
	doneOnce sync.Once
}

func newH2Stream(conn net.Conn) *h2Stream {
	s := &h2Stream{conn: conn, r: bufio.NewReaderSize(conn, 1<<16), streamWin: 65535, connWin: 65535,
		openedCh: make(chan struct{}), doneCh: make(chan struct{})}
	s.dataCond = sync.NewCond(&s.mu)
	s.winCond = sync.NewCond(&s.mu)
	return s
}

func (s *h2Stream) writeFrame(ftype, flags byte, streamID uint32, payload []byte) error {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	var hdr [9]byte
	n := len(payload)
	hdr[0], hdr[1], hdr[2] = byte(n>>16), byte(n>>8), byte(n)
	hdr[3], hdr[4] = ftype, flags
	binary.BigEndian.PutUint32(hdr[5:9], streamID)
	if _, err := s.conn.Write(hdr[:]); err != nil {
		return err
	}
	if n > 0 {
		if _, err := s.conn.Write(payload); err != nil {
			return err
		}
	}
	return nil
}

func settingsPayload() []byte {
	pairs := []struct {
		id uint16
		v  uint32
	}{{1, 65536}, {2, 0}, {4, 6291456}, {6, 262144}}
	b := make([]byte, 0, len(pairs)*6)
	for _, p := range pairs {
		var t [6]byte
		binary.BigEndian.PutUint16(t[0:2], p.id)
		binary.BigEndian.PutUint32(t[2:6], p.v)
		b = append(b, t[:]...)
	}
	return b
}

func wuPayload(inc uint32) []byte {
	b := make([]byte, 4)
	binary.BigEndian.PutUint32(b, inc)
	return b
}

func hpackStr(b []byte, s string) []byte {
	l := len(s)
	if l < 127 {
		b = append(b, byte(l))
	} else {
		b = append(b, 0x7f)
		l -= 127
		for l >= 128 {
			b = append(b, byte(l%128+128))
			l /= 128
		}
		b = append(b, byte(l))
	}
	return append(b, s...)
}

func hpackLit(name, value string) []byte {
	b := []byte{0x00} // literal header field without indexing, new name
	b = hpackStr(b, name)
	b = hpackStr(b, value)
	return b
}

func connectHeaders(authority, path string) []byte {
	var b []byte
	// pseudo-header order m,a,s,p (matches the Akamai fingerprint), then :protocol
	b = append(b, hpackLit(":method", "CONNECT")...)
	b = append(b, hpackLit(":authority", authority)...)
	b = append(b, hpackLit(":scheme", "https")...)
	b = append(b, hpackLit(":path", path)...)
	b = append(b, hpackLit(":protocol", "websocket")...)
	b = append(b, hpackLit("sec-websocket-version", "13")...)
	b = append(b, hpackLit("origin", "https://web.telegram.org")...)
	b = append(b, hpackLit("user-agent", h2UserAgent)...)
	b = append(b, hpackLit("sec-websocket-protocol", "binary")...)
	return b
}

// h2WSConnect performs the h2 preface + Extended CONNECT for a WebSocket on the
// already-TLS-established conn, returning a stream whose Read/Write carry the
// WebSocket DATA payload.
func h2WSConnect(conn net.Conn, authority, path string) (*h2Stream, error) {
	s := newH2Stream(conn)
	if _, err := conn.Write(h2Preface); err != nil {
		return nil, err
	}
	if err := s.writeFrame(fSettings, 0, 0, settingsPayload()); err != nil {
		return nil, err
	}
	if err := s.writeFrame(fWindow, 0, 0, wuPayload(15663105)); err != nil {
		return nil, err
	}
	if err := s.writeFrame(fHeaders, flEndHeaders, 1, connectHeaders(authority, path)); err != nil {
		return nil, err
	}
	go s.readLoop()
	// wait for the server to accept the Extended CONNECT (HEADERS on stream 1)
	select {
	case <-s.openedCh:
		return s, nil
	case <-s.doneCh:
		if s.err != nil {
			return nil, s.err
		}
		return nil, errH2Closed
	case <-time.After(8 * time.Second):
		s.fail(errors.New("h2 connect timeout"))
		return nil, errors.New("h2 connect timeout")
	}
}

func (s *h2Stream) fail(err error) {
	s.mu.Lock()
	if s.err == nil {
		s.err = err
	}
	s.closed = true
	s.dataCond.Broadcast()
	s.winCond.Broadcast()
	s.mu.Unlock()
	s.doneOnce.Do(func() { close(s.doneCh) })
	s.conn.Close()
}

func (s *h2Stream) readLoop() {
	hdr := make([]byte, 9)
	for {
		if _, err := io.ReadFull(s.r, hdr); err != nil {
			s.fail(err)
			return
		}
		n := int(hdr[0])<<16 | int(hdr[1])<<8 | int(hdr[2])
		ftype, flags := hdr[3], hdr[4]
		sid := binary.BigEndian.Uint32(hdr[5:9]) & 0x7fffffff
		var payload []byte
		if n > 0 {
			payload = make([]byte, n)
			if _, err := io.ReadFull(s.r, payload); err != nil {
				s.fail(err)
				return
			}
		}
		if verbose {
			m := n
			if m > 16 {
				m = 16
			}
			vlog("h2: type=%d flags=0x%x sid=%d len=%d head=%x", ftype, flags, sid, n, payload[:m])
		}
		switch ftype {
		case fSettings:
			if flags&flAck == 0 {
				s.writeFrame(fSettings, flAck, 0, nil)
			}
		case fWindow:
			if len(payload) >= 4 {
				inc := int32(binary.BigEndian.Uint32(payload) & 0x7fffffff)
				s.mu.Lock()
				if sid == 0 {
					s.connWin += inc
				} else if sid == 1 {
					s.streamWin += inc
				}
				s.winCond.Broadcast()
				s.mu.Unlock()
			}
		case fPing:
			if flags&flAck == 0 {
				s.writeFrame(fPing, flAck, 0, payload)
			}
		case fHeaders:
			if sid == 1 {
				s.openOnce.Do(func() { close(s.openedCh) })
			}
		case fData:
			if sid == 1 && n > 0 {
				s.mu.Lock()
				s.rbuf = append(s.rbuf, payload...)
				s.dataCond.Signal()
				s.mu.Unlock()
				// replenish receive flow-control windows
				s.writeFrame(fWindow, 0, 0, wuPayload(uint32(n)))
				s.writeFrame(fWindow, 0, 1, wuPayload(uint32(n)))
			}
			if flags&flEndStream != 0 {
				s.fail(io.EOF)
				return
			}
		case fRST, fGoaway:
			s.fail(errors.New("h2 reset/goaway"))
			return
		}
	}
}

func (s *h2Stream) Read(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for len(s.rbuf) == 0 && !s.closed {
		s.dataCond.Wait()
	}
	if len(s.rbuf) == 0 {
		if s.err != nil {
			return 0, s.err
		}
		return 0, io.EOF
	}
	n := copy(p, s.rbuf)
	s.rbuf = s.rbuf[n:]
	return n, nil
}

func (s *h2Stream) Write(p []byte) (int, error) {
	total := 0
	for len(p) > 0 {
		s.mu.Lock()
		for !s.closed && (s.streamWin <= 0 || s.connWin <= 0) {
			s.winCond.Wait()
		}
		if s.closed {
			err := s.err
			s.mu.Unlock()
			if err == nil {
				err = errH2Closed
			}
			return total, err
		}
		can := int(s.streamWin)
		if int(s.connWin) < can {
			can = int(s.connWin)
		}
		if can > len(p) {
			can = len(p)
		}
		if can > h2MaxFrame {
			can = h2MaxFrame
		}
		s.streamWin -= int32(can)
		s.connWin -= int32(can)
		s.mu.Unlock()
		if err := s.writeFrame(fData, 0, 1, p[:can]); err != nil {
			return total, err
		}
		p = p[can:]
		total += can
	}
	return total, nil
}

func (s *h2Stream) Close() error {
	s.fail(errH2Closed)
	return nil
}
