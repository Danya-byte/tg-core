package main

// MTProto obfuscated2 transport: parse the client's 64-byte init, derive the
// per-direction AES-256-CTR keystreams, and generate a fresh init ("relay_init")
// for the upstream (web gateway) side. Ported from the tg-ws-proxy reference.

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	crand "crypto/rand"
	"crypto/sha256"
	"encoding/binary"
)

const (
	handshakeLen = 64
	skipLen      = 8
	prekeyLen    = 32
	ivLen        = 16
	protoTagPos  = 56
	dcIdxPos     = 60
)

var (
	protoTagAbridged     = []byte{0xef, 0xef, 0xef, 0xef}
	protoTagIntermediate = []byte{0xee, 0xee, 0xee, 0xee}
	protoTagSecure       = []byte{0xdd, 0xdd, 0xdd, 0xdd}

	reservedStarts = [][]byte{
		{0x48, 0x45, 0x41, 0x44}, // HEAD
		{0x50, 0x4f, 0x53, 0x54}, // POST
		{0x47, 0x45, 0x54, 0x20}, // "GET "
		{0xee, 0xee, 0xee, 0xee},
		{0xdd, 0xdd, 0xdd, 0xdd},
		{0x16, 0x03, 0x01, 0x02},
	}
	zero64 = make([]byte, 64)
)

func ctr(key, iv []byte) cipher.Stream {
	block, err := aes.NewCipher(key)
	if err != nil {
		panic(err)
	}
	return cipher.NewCTR(block, iv)
}

// consume64 advances a CTR keystream by 64 bytes (the init header is not part of
// the data stream, so both sides skip its keystream).
func consume64(s cipher.Stream) {
	s.XORKeyStream(make([]byte, 64), zero64)
}

func reverse(b []byte) []byte {
	out := make([]byte, len(b))
	for i := range b {
		out[len(b)-1-i] = b[i]
	}
	return out
}

func sha256Key(prekey, secret []byte) []byte {
	h := sha256.New()
	h.Write(prekey)
	h.Write(secret)
	return h.Sum(nil)
}

type handshakeInfo struct {
	dc            int
	isMedia       bool
	protoTag      []byte
	decPrekeyIV   []byte // client's [8:56] (prekey32 + iv16)
}

// parseClientHandshake validates the client's obfuscated2 init against the
// proxy secret and extracts proto tag + DC index.
func parseClientHandshake(hs, secret []byte) (*handshakeInfo, bool) {
	if len(hs) < handshakeLen {
		return nil, false
	}
	decPrekeyIV := hs[skipLen : skipLen+prekeyLen+ivLen] // [8:56]
	decPrekey := decPrekeyIV[:prekeyLen]
	decIV := decPrekeyIV[prekeyLen:]

	decKey := sha256Key(decPrekey, secret)
	dec := make([]byte, handshakeLen)
	ctr(decKey, decIV).XORKeyStream(dec, hs)

	protoTag := dec[protoTagPos : protoTagPos+4]
	if !bytes.Equal(protoTag, protoTagAbridged) &&
		!bytes.Equal(protoTag, protoTagIntermediate) &&
		!bytes.Equal(protoTag, protoTagSecure) {
		return nil, false
	}

	dcIdx := int16(binary.LittleEndian.Uint16(dec[dcIdxPos : dcIdxPos+2]))
	dc := int(dcIdx)
	isMedia := dc < 0
	if dc < 0 {
		dc = -dc
	}
	// copy proto/decPrekeyIV out of the input buffer
	tag := append([]byte(nil), protoTag...)
	pkiv := append([]byte(nil), decPrekeyIV...)
	return &handshakeInfo{dc: dc, isMedia: isMedia, protoTag: tag, decPrekeyIV: pkiv}, true
}

// generateRelayInit builds a fresh 64-byte obfuscated2 init for the upstream
// side, encoding proto tag (at 56) and signed DC index (at 60) under the init's
// own CTR keystream.
func generateRelayInit(protoTag []byte, dcIdx int) []byte {
	rnd := make([]byte, handshakeLen)
	for {
		crand.Read(rnd)
		if rnd[0] == 0xef {
			continue
		}
		bad := false
		for _, rs := range reservedStarts {
			if bytes.Equal(rnd[:4], rs) {
				bad = true
				break
			}
		}
		if bad {
			continue
		}
		if bytes.Equal(rnd[4:8], []byte{0, 0, 0, 0}) {
			continue
		}
		break
	}

	encKey := rnd[skipLen : skipLen+prekeyLen]              // [8:40]
	encIV := rnd[skipLen+prekeyLen : skipLen+prekeyLen+ivLen] // [40:56]

	encFull := make([]byte, handshakeLen)
	ctr(encKey, encIV).XORKeyStream(encFull, rnd)

	tailPlain := make([]byte, 8)
	copy(tailPlain[0:4], protoTag)
	binary.LittleEndian.PutUint16(tailPlain[4:6], uint16(int16(dcIdx)))
	crand.Read(tailPlain[6:8])

	result := make([]byte, handshakeLen)
	copy(result, rnd)
	for i := 0; i < 8; i++ {
		ks := encFull[56+i] ^ rnd[56+i] // recover keystream byte
		result[56+i] = tailPlain[i] ^ ks
	}
	return result
}

type cryptoCtx struct {
	cltDec cipher.Stream // decrypt data from client
	cltEnc cipher.Stream // encrypt data to client
	tgEnc  cipher.Stream // encrypt data to telegram gateway
	tgDec  cipher.Stream // decrypt data from telegram gateway
}

func buildCryptoCtx(clientDecPrekeyIV, secret, relayInit []byte) *cryptoCtx {
	cltDecPrekey := clientDecPrekeyIV[:prekeyLen]
	cltDecIV := clientDecPrekeyIV[prekeyLen:]
	cltDecKey := sha256Key(cltDecPrekey, secret)

	rev := reverse(clientDecPrekeyIV)
	cltEncKey := sha256Key(rev[:prekeyLen], secret)
	cltEncIV := rev[prekeyLen:]

	cltDec := ctr(cltDecKey, cltDecIV)
	cltEnc := ctr(cltEncKey, cltEncIV)
	consume64(cltDec) // skip the client init keystream

	relayEncKey := relayInit[skipLen : skipLen+prekeyLen]
	relayEncIV := relayInit[skipLen+prekeyLen : skipLen+prekeyLen+ivLen]

	rrev := reverse(relayInit[skipLen : skipLen+prekeyLen+ivLen])
	relayDecKey := rrev[:prekeyLen]
	relayDecIV := rrev[prekeyLen:]

	tgEnc := ctr(relayEncKey, relayEncIV)
	tgDec := ctr(relayDecKey, relayDecIV)
	consume64(tgEnc) // skip the relay init keystream

	return &cryptoCtx{cltDec: cltDec, cltEnc: cltEnc, tgEnc: tgEnc, tgDec: tgDec}
}
