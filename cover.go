package main

// Optional browser-like HTTP/2 cover traffic: periodically fetch web.telegram.org
// over h2 (page/assets, response discarded), so this machine's connection profile
// to Telegram-web IPs includes the h2 page-load traffic a real browser makes
// alongside the h1 apiws WebSocket - not just an isolated WebSocket. Reuses the
// h2 framing in h2ws.go and the captured browser fingerprint. Defensive only.

import (
	"bufio"
	"encoding/binary"
	"io"
	mrand "math/rand"
	"net"
	"time"

	utls "github.com/refraction-networking/utls"
)

var coverPaths = []string{"/k/", "/a/", "/", "/k/"}

const coverUA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/149.0.0.0 Safari/537.36 Edg/149.0.0.0"

func coverLoop(intervalSec int) {
	if intervalSec < 5 {
		intervalSec = 30
	}
	for {
		j := intervalSec/2 + mrand.Intn(intervalSec+1)
		time.Sleep(time.Duration(j) * time.Second)
		coverFetch(15 * time.Second)
	}
}

func coverFetch(timeout time.Duration) {
	const host = "web.telegram.org"
	d := net.Dialer{Timeout: timeout}
	raw, err := d.Dial("tcp", net.JoinHostPort(host, "443"))
	if err != nil {
		vlog("cover: dial %s: %v", host, err)
		return
	}
	defer raw.Close()
	if tcp, ok := raw.(*net.TCPConn); ok {
		tcp.SetNoDelay(true)
	}
	uconn := utls.UClient(raw, &utls.Config{ServerName: host, InsecureSkipVerify: true}, utls.HelloCustom)
	if uconn.ApplyPreset(coverSpec()) != nil {
		return
	}
	uconn.SetDeadline(time.Now().Add(timeout))
	if err := uconn.Handshake(); err != nil {
		vlog("cover: handshake: %v", err)
		return
	}
	if uconn.ConnectionState().NegotiatedProtocol != "h2" {
		return
	}
	h2CoverGet(uconn, host, coverPaths[mrand.Intn(len(coverPaths))], timeout)
}

func writeRawFrame(conn net.Conn, ftype, flags byte, sid uint32, payload []byte) error {
	var h [9]byte
	n := len(payload)
	h[0], h[1], h[2] = byte(n>>16), byte(n>>8), byte(n)
	h[3], h[4] = ftype, flags
	binary.BigEndian.PutUint32(h[5:9], sid)
	if _, err := conn.Write(h[:]); err != nil {
		return err
	}
	if n > 0 {
		_, err := conn.Write(payload)
		return err
	}
	return nil
}

func coverHeaders(authority, path string) []byte {
	var b []byte
	b = append(b, hpackLit(":method", "GET")...)
	b = append(b, hpackLit(":authority", authority)...)
	b = append(b, hpackLit(":scheme", "https")...)
	b = append(b, hpackLit(":path", path)...)
	b = append(b, hpackLit("sec-ch-ua", `"Microsoft Edge";v="149", "Chromium";v="149", "Not)A;Brand";v="24"`)...)
	b = append(b, hpackLit("sec-ch-ua-mobile", "?0")...)
	b = append(b, hpackLit("sec-ch-ua-platform", `"Windows"`)...)
	b = append(b, hpackLit("upgrade-insecure-requests", "1")...)
	b = append(b, hpackLit("user-agent", coverUA)...)
	b = append(b, hpackLit("accept", "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7")...)
	b = append(b, hpackLit("sec-fetch-site", "none")...)
	b = append(b, hpackLit("sec-fetch-mode", "navigate")...)
	b = append(b, hpackLit("sec-fetch-user", "?1")...)
	b = append(b, hpackLit("sec-fetch-dest", "document")...)
	b = append(b, hpackLit("accept-encoding", "gzip, deflate, br, zstd")...)
	b = append(b, hpackLit("accept-language", "ru,en;q=0.9,en-GB;q=0.8,en-US;q=0.7")...)
	b = append(b, hpackLit("priority", "u=0, i")...)
	return b
}

func h2CoverGet(conn net.Conn, authority, path string, timeout time.Duration) {
	conn.SetDeadline(time.Now().Add(timeout))
	conn.Write(h2Preface)
	writeRawFrame(conn, fSettings, 0, 0, settingsPayload())
	writeRawFrame(conn, fWindow, 0, 0, wuPayload(15663105))
	writeRawFrame(conn, fHeaders, flEndHeaders|flEndStream, 1, coverHeaders(authority, path))

	r := bufio.NewReaderSize(conn, 1<<16)
	hdr := make([]byte, 9)
	total := 0
	for total < 1<<20 {
		if _, err := io.ReadFull(r, hdr); err != nil {
			return
		}
		n := int(hdr[0])<<16 | int(hdr[1])<<8 | int(hdr[2])
		ftype, flags := hdr[3], hdr[4]
		sid := binary.BigEndian.Uint32(hdr[5:9]) & 0x7fffffff
		if n > 0 {
			io.CopyN(io.Discard, r, int64(n))
			if sid == 1 && ftype == fData {
				total += n
			}
		}
		if ftype == fSettings && flags&flAck == 0 {
			writeRawFrame(conn, fSettings, flAck, 0, nil)
		}
		if sid == 1 && flags&flEndStream != 0 {
			vlog("cover: GET %s -> %d bytes (h2)", path, total)
			return
		}
		if ftype == fGoaway {
			return
		}
	}
	vlog("cover: GET %s -> %d bytes (capped)", path, total)
}
