package main

// Per-user browser fingerprint capture. The user runs `tg-native -capture 2444`
// once and opens https://localhost:2444 in their browser; we grab the raw TLS
// ClientHello, save it, and from then on the gateway connections mimic THAT
// browser's exact fingerprint (so each user blends with their own browser
// traffic on the whitelisted IP). Falls back to the built-in spec if none saved.

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sync"
	"time"

	utls "github.com/refraction-networking/utls"
)

// openBrowser launches the OS default browser at url (best-effort; capture also
// works if the user opens the URL by hand). Small delay so the listener is up.
func openBrowser(url string) {
	time.Sleep(400 * time.Millisecond)
	switch runtime.GOOS {
	case "windows":
		exec.Command("rundll32", "url.dll,FileProtocolHandler", url).Start()
	case "darwin":
		exec.Command("open", url).Start()
	default:
		exec.Command("xdg-open", url).Start()
	}
}

func fingerprintPath() string {
	dir, err := os.UserConfigDir()
	if err != nil {
		dir = "."
	}
	return filepath.Join(dir, "tg-native", "fingerprint.bin")
}

var (
	fpOnce sync.Once
	fpRaw  []byte
	fpOK   bool
)

// clientSpec returns a fresh ClientHelloSpec for each gateway connection: the
// captured browser fingerprint if available, else the built-in default. ALPN is
// forced to http/1.1 (the apiws WebSocket) and SNI blanked (filled per-connection).
func loadSpec() *utls.ClientHelloSpec {
	fpOnce.Do(func() {
		raw, err := os.ReadFile(fingerprintPath())
		if err == nil && len(raw) > 16 {
			f := &utls.Fingerprinter{AllowBluntMimicry: true}
			if spec, perr := f.FingerprintClientHello(raw); perr == nil && spec != nil {
				fpRaw = raw
				fpOK = true
			}
		}
	})
	if !fpOK {
		return userSpec()
	}
	f := &utls.Fingerprinter{AllowBluntMimicry: true}
	spec, err := f.FingerprintClientHello(fpRaw)
	if err != nil || spec == nil {
		return userSpec()
	}
	return spec
}

// clientSpec: for the apiws WebSocket (ALPN http/1.1). coverSpec: for h2 cover.
func clientSpec() *utls.ClientHelloSpec { return fixupSpec(loadSpec(), []string{"http/1.1"}) }
func coverSpec() *utls.ClientHelloSpec  { return fixupSpec(loadSpec(), []string{"h2", "http/1.1"}) }

func fixupSpec(spec *utls.ClientHelloSpec, alpn []string) *utls.ClientHelloSpec {
	hasSNI := false
	for _, e := range spec.Extensions {
		switch x := e.(type) {
		case *utls.SNIExtension:
			x.ServerName = ""
			hasSNI = true
		case *utls.ALPNExtension:
			x.AlpnProtocols = alpn
		}
	}
	if !hasSNI {
		spec.Extensions = append([]utls.TLSExtension{&utls.SNIExtension{}}, spec.Extensions...)
	}
	return spec
}

func usingCapturedFingerprint() bool {
	clientSpec() // ensure fpOnce ran
	return fpOK
}

func runCapture(port int) {
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		fmt.Println("capture: listen failed:", err)
		return
	}
	url := fmt.Sprintf("https://localhost:%d/", port)
	fmt.Println("================ fingerprint capture ================")
	fmt.Println("  Opening your default browser (a security/connection error is EXPECTED):")
	fmt.Printf("    %s\n", url)
	fmt.Println("  If it didn't open, paste that URL into YOUR browser manually.")
	fmt.Println("  Waiting for the browser's TLS ClientHello...")
	go openBrowser(url)
	for {
		c, err := ln.Accept()
		if err != nil {
			continue
		}
		raw, ok := readClientHelloRecord(c)
		c.Close()
		if !ok || len(raw) < 16 {
			continue
		}
		f := &utls.Fingerprinter{AllowBluntMimicry: true}
		spec, perr := f.FingerprintClientHello(raw)
		if perr != nil || spec == nil {
			fmt.Println("  not a valid ClientHello, waiting again:", perr)
			continue
		}
		os.MkdirAll(filepath.Dir(fingerprintPath()), 0700)
		if err := os.WriteFile(fingerprintPath(), raw, 0600); err != nil {
			fmt.Println("  save failed:", err)
			return
		}
		fmt.Printf("  CAPTURED: %d ciphers, %d extensions -> %s\n",
			len(spec.CipherSuites), len(spec.Extensions), fingerprintPath())
		fmt.Println("  Done. Start tg-native normally; it now matches your browser.")
		return
	}
}

func readClientHelloRecord(c net.Conn) ([]byte, bool) {
	c.SetReadDeadline(time.Now().Add(20 * time.Second))
	hdr := make([]byte, 5)
	if _, err := io.ReadFull(c, hdr); err != nil {
		return nil, false
	}
	if hdr[0] != 0x16 { // TLS handshake record
		return nil, false
	}
	n := int(binary.BigEndian.Uint16(hdr[3:5]))
	if n <= 0 || n > 65535 {
		return nil, false
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(c, body); err != nil {
		return nil, false
	}
	return append(hdr, body...), true
}
