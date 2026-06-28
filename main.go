package main

// tg-native: a local/deployable MTProto proxy that bridges Telegram clients to
// Telegram's web gateway over WebSocket (wss://kws{dc}.web.telegram.org/apiws),
// reaching the gateway via Telegram IPs RU TSPU does not throttle. Supports
// multiple secrets (multi-user) and many concurrent clients.
// Build: go build -o tg-native.exe .

import (
	"crypto/rand"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

const socketBufSize = 512 * 1024

// WinDivert filter for Telegram voice/video call traffic (STUN + UDP to Telegram ranges).
const defaultCallsFilter = "outbound and udp and (udp.DstPort == 3478 or udp.SrcPort == 3478 or " +
	"(ip.DstAddr >= 91.108.0.0 and ip.DstAddr <= 91.108.63.255) or " +
	"(ip.DstAddr >= 149.154.160.0 and ip.DstAddr <= 149.154.175.255) or " +
	"(ip.DstAddr >= 91.105.192.0 and ip.DstAddr <= 91.105.195.255))"

// Whitelisted/un-throttled gateway IPs per DC (2/4 use the known-clean 149.154.167.220).
var defaultTargets = map[int]string{
	1: "149.154.175.50",
	2: "149.154.167.220",
	3: "149.154.175.100",
	4: "149.154.167.220",
	5: "149.154.171.5",
}

// Direct DC IPs for the TCP fallback (throttled, but keeps the client connected).
var fallbackIPs = map[int]string{
	1:   "149.154.175.50",
	2:   "149.154.167.51",
	3:   "149.154.175.100",
	4:   "149.154.167.91",
	5:   "149.154.171.5",
	203: "91.105.192.100",
}

var (
	verbose bool
	targets = map[int]string{}
)

func vlog(format string, a ...any) {
	if verbose {
		log.Printf(format, a...)
	}
}

func wsDomains(dc int) []string {
	if dc == 203 {
		dc = 2
	}
	return []string{
		fmt.Sprintf("kws%d.web.telegram.org", dc),
		fmt.Sprintf("kws%d-1.web.telegram.org", dc),
	}
}

func main() {
	host := flag.String("host", "127.0.0.1", "listen host (0.0.0.0 to serve remote clients)")
	port := flag.Int("port", 2443, "listen port")
	logPath := flag.String("log", "", "also append logs to this file")
	secretsFile := flag.String("secrets-file", "", "file with one 32-hex secret per line (default: config dir)")
	genN := flag.Int("gen", 0, "ensure at least N secrets exist (generate missing)")
	poolSize := flag.Int("pool", 3, "warm WS connections per DC (0 = off)")
	fakeTLSDomain := flag.String("fake-tls-domain", "", "masking domain for fake-TLS (ee) links/probes, e.g. www.microsoft.com")
	calls := flag.Bool("calls", false, "enable WinDivert UDP/STUN desync for voice/video calls (needs admin + WinDivert.dll)")
	callsTTL := flag.Int("calls-ttl", 4, "TTL for fake call decoy packets")
	callsRepeats := flag.Int("calls-repeats", 2, "fake decoy packets per real call packet")
	callsFilter := flag.String("calls-filter", defaultCallsFilter, "WinDivert filter for call traffic")
	capturePort := flag.Int("capture", 0, "capture YOUR browser's TLS fingerprint on this port then exit (e.g. -capture 2444)")
	cover := flag.Bool("cover", false, "browser-like h2 cover traffic to web.telegram.org (defensive blending)")
	coverIv := flag.Int("cover-interval", 150, "average seconds between cover fetches")
	var secretFlags multiFlag
	flag.Var(&secretFlags, "secret", "explicit MTProto secret (32 hex), repeatable")
	var targetFlags multiFlag
	flag.Var(&targetFlags, "target", "override gateway IP for a DC, e.g. -target 2:149.154.167.220 (repeatable)")
	flag.BoolVar(&verbose, "v", false, "verbose logging")
	flag.Parse()

	if *logPath != "" {
		if f, err := os.OpenFile(*logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600); err == nil {
			log.SetOutput(io.MultiWriter(os.Stderr, f))
		}
	}

	if *capturePort > 0 {
		runCapture(*capturePort)
		return
	}

	for dc, ip := range defaultTargets {
		targets[dc] = ip
	}
	for _, tf := range targetFlags {
		parts := strings.SplitN(tf, ":", 2)
		if len(parts) == 2 {
			if dc, err := strconv.Atoi(parts[0]); err == nil {
				targets[dc] = parts[1]
			}
		}
	}

	secrets, secFile := loadSecrets(secretFlags, *secretsFile, *genN)
	initPools(*poolSize)
	if *calls {
		startCallsEngine(*callsFilter, *callsTTL, *callsRepeats)
	}
	if *cover {
		go coverLoop(*coverIv)
	}

	ln, err := net.Listen("tcp", net.JoinHostPort(*host, strconv.Itoa(*port)))
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "address") &&
			(strings.Contains(strings.ToLower(err.Error()), "in use") ||
				strings.Contains(strings.ToLower(err.Error()), "only one usage")) {
			log.Printf("port %d is already in use - tg-native is probably already running.", *port)
			log.Printf("  -> stop the other instance (run stop.bat) or start with another port (-port NNNN).")
			os.Exit(1)
		}
		log.Fatalf("listen on %s:%d: %v", *host, *port, err)
	}

	lh := linkHost(*host)
	fmt.Println(strings.Repeat("=", 64))
	fmt.Println("  tg-native - MTProto <-> WebSocket gateway bridge (multi-user)")
	fmt.Println("  https://github.com/Danya-byte/tg-core")
	fmt.Printf("  Listening:  %s:%d   pool=%d   secrets=%d\n", *host, *port, *poolSize, len(secrets))
	fpSrc := "built-in default (run -capture to match your browser)"
	if usingCapturedFingerprint() {
		fpSrc = "captured browser -> " + fingerprintPath()
	}
	fmt.Printf("  Fingerprint: %s\n", fpSrc)
	fmt.Printf("  Secrets:    %s\n", secFile)
	fmt.Println(strings.Repeat("-", 64))
	fmt.Println("  Per-user links (Telegram Desktop / mobile: open the link):")
	domHex := hex.EncodeToString([]byte(*fakeTLSDomain))
	for i, s := range secrets {
		sh := hex.EncodeToString(s)
		fmt.Printf("    [%d] dd: tg://proxy?server=%s&port=%d&secret=dd%s\n", i+1, lh, *port, sh)
		if *fakeTLSDomain != "" {
			fmt.Printf("        ee: tg://proxy?server=%s&port=%d&secret=ee%s%s\n", lh, *port, sh, domHex)
		}
	}
	fmt.Println(strings.Repeat("=", 64))

	for {
		c, err := ln.Accept()
		if err != nil {
			log.Printf("accept: %v", err)
			continue
		}
		go handleClient(c, secrets, *fakeTLSDomain)
	}
}

func handleClient(client net.Conn, secrets [][]byte, maskDomain string) {
	defer client.Close()
	if tc, ok := client.(*net.TCPConn); ok {
		tc.SetNoDelay(true)
		tc.SetReadBuffer(socketBufSize)
		tc.SetWriteBuffer(socketBufSize)
	}
	label := client.RemoteAddr().String()

	client.SetReadDeadline(time.Now().Add(10 * time.Second))

	var stream io.ReadWriteCloser = client
	hs := make([]byte, handshakeLen)
	var matched []byte

	first := make([]byte, 1)
	if _, err := io.ReadFull(client, first); err != nil {
		return
	}

	if first[0] == tlsRecordHandshake {
		// fake-TLS (ee): client opens with a TLS ClientHello
		hello, err := readClientHello(client, first[0])
		if err != nil {
			return
		}
		var cr, sid []byte
		for _, s := range secrets {
			if c, sd, ok := verifyClientHello(hello, s); ok {
				matched, cr, sid = s, c, sd
				break
			}
		}
		if matched == nil {
			vlog("[%s] fake-TLS verify failed -> masking", label)
			maskingFallback(client, hello, maskDomain)
			return
		}
		if _, err := client.Write(buildServerHello(matched, cr, sid)); err != nil {
			return
		}
		stream = newFakeTLSStream(client)
		if _, err := io.ReadFull(stream, hs); err != nil {
			vlog("[%s] read obfs init in TLS: %v", label, err)
			return
		}
	} else {
		// plain (dd): the first byte is part of the 64-byte obfuscated init
		hs[0] = first[0]
		if _, err := io.ReadFull(client, hs[1:]); err != nil {
			return
		}
	}
	client.SetReadDeadline(time.Time{})

	var info *handshakeInfo
	var secret []byte
	if matched != nil {
		if hi, ok := parseClientHandshake(hs, matched); ok {
			info, secret = hi, matched
		}
	} else {
		for _, s := range secrets {
			if hi, ok := parseClientHandshake(hs, s); ok {
				info, secret = hi, s
				break
			}
		}
	}
	if info == nil {
		log.Printf("[%s] bad handshake (no matching secret/proto)", label)
		return
	}

	dcIdx := info.dc
	if info.isMedia {
		dcIdx = -info.dc
	}
	relayInit := generateRelayInit(info.protoTag, dcIdx)
	ctx := buildCryptoCtx(info.decPrekeyIV, secret, relayInit)
	proto := protoKindFromTag(info.protoTag)

	mediaTag := ""
	if info.isMedia {
		mediaTag = " media"
	}

	if ws, domain := acquireWS(info.dc); ws != nil {
		log.Printf("[%s] DC%d%s -> wss://%s/apiws via %s", label, info.dc, mediaTag, domain, targets[info.dc])
		if serr := ws.send(relayInit); serr == nil {
			bridgeWS(stream, ws, ctx, newMsgSplitter(relayInit, proto), label)
			return
		}
		ws.close()
		vlog("[%s] DC%d%s relay_init send failed, fallback", label, info.dc, mediaTag)
	}

	// Fallback: direct TCP to the DC (throttled, but keeps Telegram connected).
	fb := fallbackIPs[info.dc]
	if fb == "" {
		log.Printf("[%s] DC%d%s no route", label, info.dc, mediaTag)
		return
	}
	remote, err := net.DialTimeout("tcp", net.JoinHostPort(fb, "443"), 10*time.Second)
	if err != nil {
		log.Printf("[%s] DC%d%s TCP fallback failed: %v", label, info.dc, mediaTag, err)
		return
	}
	log.Printf("[%s] DC%d%s -> TCP fallback %s:443", label, info.dc, mediaTag, fb)
	if _, err := remote.Write(relayInit); err != nil {
		remote.Close()
		return
	}
	bridgeTCP(stream, remote, ctx, label)
}

// bridgeWS: client TCP <-> gateway WS, with re-encryption and packet splitting.
func bridgeWS(client io.ReadWriteCloser, ws *wsConn, ctx *cryptoCtx, sp *msgSplitter, label string) {
	var once sync.Once
	done := make(chan struct{})
	stop := func() { once.Do(func() { close(done); ws.close(); client.Close() }) }

	go func() {
		defer stop()
		buf := make([]byte, 128*1024)
		for {
			n, err := client.Read(buf)
			if n > 0 {
				plain := make([]byte, n)
				ctx.cltDec.XORKeyStream(plain, buf[:n])
				cipherb := make([]byte, n)
				ctx.tgEnc.XORKeyStream(cipherb, plain)
				for _, part := range sp.split(cipherb) {
					if err := ws.send(part); err != nil {
						return
					}
				}
			}
			if err != nil {
				if tail := sp.flush(); tail != nil {
					ws.send(tail)
				}
				return
			}
		}
	}()

	go func() {
		defer stop()
		for {
			data, err := ws.recv()
			if err != nil {
				return
			}
			plain := make([]byte, len(data))
			ctx.tgDec.XORKeyStream(plain, data)
			out := make([]byte, len(data))
			ctx.cltEnc.XORKeyStream(out, plain)
			if _, err := client.Write(out); err != nil {
				return
			}
		}
	}()

	<-done
}

// bridgeTCP: client TCP <-> DC TCP, with re-encryption (no framing).
func bridgeTCP(client io.ReadWriteCloser, remote net.Conn, ctx *cryptoCtx, label string) {
	var once sync.Once
	done := make(chan struct{})
	stop := func() { once.Do(func() { close(done); remote.Close(); client.Close() }) }

	go func() {
		defer stop()
		buf := make([]byte, 128*1024)
		for {
			n, err := client.Read(buf)
			if n > 0 {
				plain := make([]byte, n)
				ctx.cltDec.XORKeyStream(plain, buf[:n])
				out := make([]byte, n)
				ctx.tgEnc.XORKeyStream(out, plain)
				if _, werr := remote.Write(out); werr != nil {
					return
				}
			}
			if err != nil {
				return
			}
		}
	}()
	go func() {
		defer stop()
		buf := make([]byte, 128*1024)
		for {
			n, err := remote.Read(buf)
			if n > 0 {
				plain := make([]byte, n)
				ctx.tgDec.XORKeyStream(plain, buf[:n])
				out := make([]byte, n)
				ctx.cltEnc.XORKeyStream(out, plain)
				if _, werr := client.Write(out); werr != nil {
					return
				}
			}
			if err != nil {
				return
			}
		}
	}()
	<-done
}

// loadSecrets gathers secrets from the config file, explicit flags, and the old
// single-secret file (migrated), tops up to genN, persists them, and returns them.
func loadSecrets(explicit []string, file string, genN int) ([][]byte, string) {
	if file == "" {
		dir, err := os.UserConfigDir()
		if err != nil {
			dir = "."
		}
		file = filepath.Join(dir, "tg-native", "secrets.txt")
	}
	os.MkdirAll(filepath.Dir(file), 0700)

	seen := map[string]bool{}
	var secrets [][]byte
	add := func(s string) {
		s = strings.ToLower(strings.TrimSpace(s))
		if s == "" || seen[s] {
			return
		}
		b, err := hex.DecodeString(s)
		if err != nil || len(b) != 16 {
			return
		}
		seen[s] = true
		secrets = append(secrets, b)
	}

	// migrate the old single-secret file so existing proxy configs keep working
	if b, err := os.ReadFile(filepath.Join(filepath.Dir(file), "secret.hex")); err == nil {
		add(string(b))
	}
	if data, err := os.ReadFile(file); err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			add(line)
		}
	}
	for _, s := range explicit {
		add(s)
	}
	for len(secrets) < genN {
		sb := make([]byte, 16)
		rand.Read(sb)
		add(hex.EncodeToString(sb))
	}
	if len(secrets) == 0 {
		sb := make([]byte, 16)
		rand.Read(sb)
		add(hex.EncodeToString(sb))
	}

	lines := make([]string, 0, len(secrets))
	for _, s := range secrets {
		lines = append(lines, hex.EncodeToString(s))
	}
	os.WriteFile(file, []byte(strings.Join(lines, "\n")+"\n"), 0600)
	return secrets, file
}

// linkHost resolves the host to advertise in tg:// links (LAN IP for 0.0.0.0).
func linkHost(host string) string {
	if host == "0.0.0.0" || host == "" {
		if c, err := net.Dial("udp", "8.8.8.8:80"); err == nil {
			defer c.Close()
			return c.LocalAddr().(*net.UDPAddr).IP.String()
		}
		return "127.0.0.1"
	}
	return host
}

type multiFlag []string

func (m *multiFlag) String() string { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error {
	*m = append(*m, v)
	return nil
}
