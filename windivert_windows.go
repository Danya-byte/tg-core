//go:build windows

package main

// Calls desync engine: captures outbound Telegram call UDP/STUN packets via the
// WinDivert driver and injects a low-TTL fake STUN decoy before each real packet
// to desync the TSPU DPI (zapret-style "fake" for UDP). Needs admin + WinDivert.dll.

import (
	crand "crypto/rand"
	"encoding/binary"
	"log"
	"syscall"
	"unsafe"
)

const invalidHandle = ^uintptr(0)

var (
	wdOpen *syscall.Proc
	wdRecv *syscall.Proc
	wdSend *syscall.Proc
	wdCalc *syscall.Proc
)

func startCallsEngine(filter string, ttl, repeats int) {
	dll, err := syscall.LoadDLL("WinDivert.dll")
	if err != nil {
		log.Printf("calls: WinDivert.dll not found (%v) - calls desync disabled", err)
		return
	}
	wdOpen = dll.MustFindProc("WinDivertOpen")
	wdRecv = dll.MustFindProc("WinDivertRecv")
	wdSend = dll.MustFindProc("WinDivertSend")
	wdCalc = dll.MustFindProc("WinDivertHelperCalcChecksums")

	fb, err := syscall.BytePtrFromString(filter)
	if err != nil {
		log.Printf("calls: bad filter: %v", err)
		return
	}
	// WinDivertOpen(filter, layer=NETWORK(0), priority=0, flags=0)
	h, _, errno := wdOpen.Call(uintptr(unsafe.Pointer(fb)), 0, 0, 0)
	if h == invalidHandle {
		log.Printf("calls: WinDivertOpen failed (%v) - run as Administrator and keep WinDivert64.sys next to the exe. Calls desync disabled.", errno)
		return
	}
	log.Printf("calls: WinDivert desync ACTIVE (ttl=%d repeats=%d)", ttl, repeats)
	if repeats < 1 {
		repeats = 1
	}
	go runDivert(h, ttl, repeats)
}

func runDivert(handle uintptr, ttl, repeats int) {
	packet := make([]byte, 0xFFFF)
	addr := make([]byte, 64)
	for {
		var recvLen uint32
		r, _, _ := wdRecv.Call(handle,
			uintptr(unsafe.Pointer(&packet[0])), uintptr(len(packet)),
			uintptr(unsafe.Pointer(&recvLen)), uintptr(unsafe.Pointer(&addr[0])))
		if r == 0 || recvLen == 0 {
			continue
		}
		pkt := packet[:recvLen]

		// Impostor (a packet we injected, recaptured) -> just pass through.
		flags := binary.LittleEndian.Uint32(addr[8:12])
		impostor := (flags>>19)&1 == 1

		if !impostor && len(pkt) >= 28 && pkt[0]>>4 == 4 && pkt[9] == 17 {
			if fake := buildFakeUDP(pkt, ttl); fake != nil {
				fa := make([]byte, 64)
				copy(fa, addr)
				wdCalc.Call(uintptr(unsafe.Pointer(&fake[0])), uintptr(len(fake)), uintptr(unsafe.Pointer(&fa[0])), 0)
				var sl uint32
				for i := 0; i < repeats; i++ {
					wdSend.Call(handle, uintptr(unsafe.Pointer(&fake[0])), uintptr(len(fake)),
						uintptr(unsafe.Pointer(&sl)), uintptr(unsafe.Pointer(&fa[0])))
				}
			}
		}

		// reinject the real packet
		var sl uint32
		wdSend.Call(handle, uintptr(unsafe.Pointer(&packet[0])), uintptr(recvLen),
			uintptr(unsafe.Pointer(&sl)), uintptr(unsafe.Pointer(&addr[0])))
	}
}

// buildFakeUDP makes a low-TTL IPv4/UDP decoy carrying a fake STUN binding
// request, same 5-tuple as the real packet. It dies before the server (low TTL)
// but the DPI sees it first.
func buildFakeUDP(pkt []byte, ttl int) []byte {
	ihl := int(pkt[0]&0x0f) * 4
	if ihl < 20 || len(pkt) < ihl+8 {
		return nil
	}
	stun := makeStun()
	fake := make([]byte, ihl+8+len(stun))
	copy(fake, pkt[:ihl+8])
	copy(fake[ihl+8:], stun)
	binary.BigEndian.PutUint16(fake[2:4], uint16(len(fake)))   // IP total length
	fake[8] = byte(ttl)                                        // TTL
	binary.BigEndian.PutUint16(fake[ihl+4:ihl+6], uint16(8+len(stun))) // UDP length
	fake[10], fake[11] = 0, 0                                  // IP checksum (recalc)
	fake[ihl+6], fake[ihl+7] = 0, 0                            // UDP checksum (recalc)
	return fake
}

func makeStun() []byte {
	b := []byte{0x00, 0x01, 0x00, 0x00, 0x21, 0x12, 0xa4, 0x42}
	tx := make([]byte, 12)
	crand.Read(tx)
	return append(b, tx...)
}
