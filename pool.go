package main

// Per-DC pool of pre-warmed WebSocket connections to the gateway. New Telegram
// connections grab a ready (already TLS+WS-upgraded) conn instead of paying the
// handshake latency. relay_init is sent at claim time, not while pooled.

import "time"

type pooledWS struct {
	ws     *wsConn
	domain string
	born   time.Time
}

type wsPool struct {
	target  string
	domains []string
	ch      chan pooledWS
	size    int
	maxAge  time.Duration
}

var pools = map[int]*wsPool{}

func initPools(size int) {
	if size <= 0 {
		return
	}
	for dc, target := range targets {
		if target == "" {
			continue
		}
		p := &wsPool{
			target:  target,
			domains: wsDomains(dc),
			ch:      make(chan pooledWS, size),
			size:    size,
			maxAge:  10 * time.Second,
		}
		pools[dc] = p
		go p.fill()
	}
}

func (p *wsPool) fill() {
	for {
		if len(p.ch) >= p.size {
			time.Sleep(500 * time.Millisecond)
			continue
		}
		ws, domain, err := wsConnectRace(p.target, p.domains, "/apiws", 8*time.Second)
		if err != nil {
			time.Sleep(2 * time.Second)
			continue
		}
		select {
		case p.ch <- pooledWS{ws, domain, time.Now()}:
		default:
			ws.close()
		}
	}
}

func (p *wsPool) get() (*wsConn, string, bool) {
	for {
		select {
		case pw := <-p.ch:
			if time.Since(pw.born) > p.maxAge {
				pw.ws.close()
				continue
			}
			return pw.ws, pw.domain, true
		default:
			return nil, "", false
		}
	}
}

// acquireWS returns a pooled-or-fresh gateway WS for the DC, or (nil,"").
func acquireWS(dc int) (*wsConn, string) {
	if targets[dc] == "" {
		return nil, ""
	}
	if p := pools[dc]; p != nil {
		if ws, domain, ok := p.get(); ok {
			return ws, domain
		}
	}
	ws, domain, err := wsConnectRace(targets[dc], wsDomains(dc), "/apiws", 8*time.Second)
	if err != nil {
		return nil, ""
	}
	return ws, domain
}
