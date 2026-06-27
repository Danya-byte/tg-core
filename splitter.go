package main

// msgSplitter splits the re-obfuscated TCP stream into individual MTProto
// transport packets, so each can be sent as one WebSocket frame (the gateway
// expects one packet per frame). It mirrors tgEnc's keystream with its own CTR
// decryptor to read packet lengths from the plaintext while passing through the
// matching ciphertext untouched.

import (
	"crypto/cipher"
	"encoding/binary"
)

type protoKind int

const (
	protoAbridged protoKind = iota
	protoIntermediate
	protoSecure // padded intermediate
)

func protoKindFromTag(tag []byte) protoKind {
	switch {
	case tag[0] == 0xef:
		return protoAbridged
	case tag[0] == 0xee:
		return protoIntermediate
	default:
		return protoSecure
	}
}

type msgSplitter struct {
	dec       cipher.Stream
	proto     protoKind
	cipherBuf []byte
	plainBuf  []byte
	disabled  bool
}

func newMsgSplitter(relayInit []byte, proto protoKind) *msgSplitter {
	s := ctr(relayInit[skipLen:skipLen+prekeyLen], relayInit[skipLen+prekeyLen:skipLen+prekeyLen+ivLen])
	consume64(s)
	return &msgSplitter{dec: s, proto: proto}
}

// split returns zero or more complete MTProto transport packets (ciphertext).
func (m *msgSplitter) split(chunk []byte) [][]byte {
	if len(chunk) == 0 {
		return nil
	}
	if m.disabled {
		return [][]byte{append([]byte(nil), chunk...)}
	}
	plain := make([]byte, len(chunk))
	m.dec.XORKeyStream(plain, chunk)
	m.cipherBuf = append(m.cipherBuf, chunk...)
	m.plainBuf = append(m.plainBuf, plain...)

	var parts [][]byte
	offset := 0
	bufLen := len(m.cipherBuf)
	for offset < bufLen {
		pl, ok := m.nextPacketLen(offset, bufLen-offset)
		if !ok {
			break
		}
		if pl <= 0 {
			// unknown framing: forward remainder as-is, stop splitting
			parts = append(parts, append([]byte(nil), m.cipherBuf[offset:]...))
			offset = bufLen
			m.disabled = true
			break
		}
		parts = append(parts, append([]byte(nil), m.cipherBuf[offset:offset+pl]...))
		offset += pl
	}
	if offset > 0 {
		m.cipherBuf = m.cipherBuf[offset:]
		m.plainBuf = m.plainBuf[offset:]
	}
	return parts
}

func (m *msgSplitter) flush() []byte {
	if len(m.cipherBuf) == 0 {
		return nil
	}
	tail := append([]byte(nil), m.cipherBuf...)
	m.cipherBuf = m.cipherBuf[:0]
	m.plainBuf = m.plainBuf[:0]
	return tail
}

// nextPacketLen returns (packetLen, ok). ok=false means "need more bytes".
// packetLen<=0 means "unknown framing, give up splitting".
func (m *msgSplitter) nextPacketLen(offset, avail int) (int, bool) {
	if avail <= 0 {
		return 0, false
	}
	if m.proto == protoAbridged {
		return m.nextAbridgedLen(offset, avail)
	}
	return m.nextIntermediateLen(offset, avail)
}

func (m *msgSplitter) nextAbridgedLen(offset, avail int) (int, bool) {
	first := m.plainBuf[offset]
	var payloadLen, headerLen int
	if first == 0x7f || first == 0xff {
		if avail < 4 {
			return 0, false
		}
		payloadLen = int(uint32(m.plainBuf[offset+1])|
			uint32(m.plainBuf[offset+2])<<8|
			uint32(m.plainBuf[offset+3])<<16) * 4
		headerLen = 4
	} else {
		payloadLen = int(first&0x7f) * 4
		headerLen = 1
	}
	if payloadLen <= 0 {
		return 0, true
	}
	pkt := headerLen + payloadLen
	if avail < pkt {
		return 0, false
	}
	return pkt, true
}

func (m *msgSplitter) nextIntermediateLen(offset, avail int) (int, bool) {
	if avail < 4 {
		return 0, false
	}
	payloadLen := int(binary.LittleEndian.Uint32(m.plainBuf[offset:offset+4]) & 0x7fffffff)
	if payloadLen <= 0 {
		return 0, true
	}
	pkt := 4 + payloadLen
	if avail < pkt {
		return 0, false
	}
	return pkt, true
}
