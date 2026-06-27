//go:build !windows

package main

import "log"

func startCallsEngine(filter string, ttl, repeats int) {
	log.Printf("calls: WinDivert desync is Windows-only - disabled")
}
