package main

// Computes the JA4 TLS-client fingerprint of the ClientHello tg-native sends to
// the gateway (uTLS Chrome-120, ALPN narrowed to http/1.1) and of stock
// Chrome-120 (ALPN h2), so we can see the exact gap vs a real browser.

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net"
	"sort"
	"strings"

	utls "github.com/refraction-networking/utls"
)

var dbg bool

func isGrease(v uint16) bool {
	return (v&0xff) == (v>>8) && (v&0x0f) == 0x0a
}

func helloBytes(narrowALPN bool) []byte {
	c1, _ := net.Pipe()
	u := utls.UClient(c1, &utls.Config{ServerName: "web.telegram.org", InsecureSkipVerify: true}, utls.HelloCustom)
	spec, err := utls.UTLSIdToSpec(utls.HelloChrome_120)
	if err != nil {
		panic(err)
	}
	if narrowALPN {
		for _, e := range spec.Extensions {
			if a, ok := e.(*utls.ALPNExtension); ok {
				a.AlpnProtocols = []string{"http/1.1"}
			}
		}
	}
	if err := u.ApplyPreset(&spec); err != nil {
		panic(err)
	}
	if err := u.BuildHandshakeState(); err != nil {
		panic(err)
	}
	return u.HandshakeState.Hello.Raw
}

func ja4(raw []byte) string {
	// strip 4-byte handshake header if present
	if len(raw) > 4 && raw[0] == 0x01 {
		raw = raw[4:]
	}
	p := 0
	rd2 := func() uint16 { v := binary.BigEndian.Uint16(raw[p : p+2]); p += 2; return v }
	legacyVer := rd2()
	p += 32 // random
	sidLen := int(raw[p])
	p++
	p += sidLen
	csLen := int(rd2())
	var ciphers []uint16
	for i := 0; i < csLen; i += 2 {
		c := binary.BigEndian.Uint16(raw[p+i : p+i+2])
		if !isGrease(c) {
			ciphers = append(ciphers, c)
		}
	}
	p += csLen
	compLen := int(raw[p])
	p++
	p += compLen
	extTotalLen := int(rd2())
	extEnd := p + extTotalLen

	var extIDs []uint16
	var sigAlgs []uint16
	var firstALPN string
	hasSNI := false
	supVer := legacyVer
	for p < extEnd {
		et := rd2()
		el := int(rd2())
		data := raw[p : p+el]
		p += el
		if isGrease(et) {
			continue
		}
		extIDs = append(extIDs, et)
		switch et {
		case 0x0000:
			hasSNI = true
		case 0x0010: // ALPN
			if len(data) >= 3 {
				plen := int(data[2])
				if len(data) >= 3+plen {
					firstALPN = string(data[3 : 3+plen])
				}
			}
		case 0x000d: // signature_algorithms
			if len(data) >= 2 {
				n := int(binary.BigEndian.Uint16(data[0:2]))
				for i := 0; i+2 <= n; i += 2 {
					sigAlgs = append(sigAlgs, binary.BigEndian.Uint16(data[2+i:2+i+2]))
				}
			}
		case 0x002b: // supported_versions
			best := uint16(0)
			for i := 1; i+2 <= len(data); i += 2 {
				v := binary.BigEndian.Uint16(data[i : i+2])
				if !isGrease(v) && v > best {
					best = v
				}
			}
			if best != 0 {
				supVer = best
			}
		}
	}

	verMap := map[uint16]string{0x0304: "13", 0x0303: "12", 0x0302: "11", 0x0301: "10"}
	verStr := verMap[supVer]
	if verStr == "" {
		verStr = "00"
	}
	sni := "i"
	if hasSNI {
		sni = "d"
	}
	alpn := "00"
	if firstALPN != "" {
		alpn = string(firstALPN[0]) + string(firstALPN[len(firstALPN)-1])
	}
	ja4a := fmt.Sprintf("t%s%s%02d%02d%s", verStr, sni, len(ciphers), len(extIDs), alpn)

	hexList := func(vs []uint16) []string {
		out := make([]string, len(vs))
		for i, v := range vs {
			out[i] = fmt.Sprintf("%04x", v)
		}
		return out
	}
	cs := hexList(ciphers)
	sort.Strings(cs)
	ja4b := sha12(strings.Join(cs, ","))

	var extForHash []uint16
	for _, e := range extIDs {
		if e == 0x0000 || e == 0x0010 || e == 0x0015 {
			continue
		}
		extForHash = append(extForHash, e)
	}
	es := hexList(extForHash)
	sort.Strings(es)
	sa := strings.Join(hexList(sigAlgs), ",")
	if dbg {
		fmt.Println("    ext-hash:", strings.Join(es, ","))
		fmt.Println("    sigalgs :", sa)
	}
	ja4c := sha12(strings.Join(es, ",") + "_" + sa)

	return ja4a + "_" + ja4b + "_" + ja4c
}

func sha12(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])[:12]
}

// userSpec reproduces the captured (AV-MITM, no-GREASE) ClientHello exactly.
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
			&utls.RenegotiationInfoExtension{Renegotiation: utls.RenegotiateOnceAsClient}, // ff01
			&utls.SNIExtension{},                                                          // 0000
			&utls.SupportedPointsExtension{SupportedPoints: []byte{0, 1, 2}},              // 000b
			&utls.SupportedCurvesExtension{Curves: []utls.CurveID{utls.X25519, utls.CurveP256, utls.CurveP384}}, // 000a
			&utls.SessionTicketExtension{},                                               // 0023
			&utls.StatusRequestExtension{},                                               // 0005
			&utls.ALPNExtension{AlpnProtocols: []string{"http/1.1"}},                      // 0010 (WS uses h1)
			&utls.SCTExtension{},                                                          // 0012
			&utls.ExtendedMasterSecretExtension{},                                         // 0017
			&utls.SignatureAlgorithmsExtension{SupportedSignatureAlgorithms: []utls.SignatureScheme{
				utls.ECDSAWithP256AndSHA256, utls.PSSWithSHA256, utls.PKCS1WithSHA256,
				utls.ECDSAWithP384AndSHA384, utls.PSSWithSHA384, utls.PKCS1WithSHA384,
				utls.PSSWithSHA512, utls.PKCS1WithSHA512,
			}}, // 000d
			&utls.SupportedVersionsExtension{Versions: []uint16{utls.VersionTLS13, utls.VersionTLS12}}, // 002b
			&utls.PSKKeyExchangeModesExtension{Modes: []uint8{utls.PskModeDHE}},                        // 002d
			&utls.KeyShareExtension{KeyShares: []utls.KeyShare{{Group: utls.X25519}}},                  // 0033
			&utls.UtlsPaddingExtension{GetPaddingLen: utls.BoringPaddingStyle},                         // 0015
		},
	}
}

func edgeHelloBytes() []byte {
	c1, _ := net.Pipe()
	u := utls.UClient(c1, &utls.Config{ServerName: "web.telegram.org", InsecureSkipVerify: true}, utls.HelloCustom)
	if err := u.ApplyPreset(userSpec()); err != nil {
		panic(err)
	}
	if err := u.BuildHandshakeState(); err != nil {
		panic(err)
	}
	return u.HandshakeState.Hello.Raw
}

func main() {
	target := "t13d1514h1_8daaf6152771_1eb89897b454" // browser's apiws WebSocket = h1
	fmt.Println("ours-now (Chrome-120, h1):", ja4(helloBytes(true)))
	fmt.Println("chrome120 (h2):           ", ja4(helloBytes(false)))
	fmt.Println("edge149-match components:")
	dbg = true
	got := ja4(edgeHelloBytes())
	dbg = false
	fmt.Println("edge149-match (h2):       ", got)
	fmt.Println("user target:              ", target)
	fmt.Println("target ext-hash: 0005,000a,000b,000d,0012,0017,0023,002b,002d,0033,ff01")
	fmt.Println("target sigalgs : 0403,0804,0401,0503,0805,0501,0806,0601")
	fmt.Println("MATCH:", got == target)
}
