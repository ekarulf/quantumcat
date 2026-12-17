package main

import (
	"log"
	"sync/atomic"

	"tailscale.com/types/key"
)

// The map is immutable. Only the counters change, with space proportional
// to the configured servers, independent of connecting clients.
type policy struct {
	servers map[key.NodePublic]*usage
	denied  atomic.Uint64
}

type usage struct {
	id      string
	in, out atomic.Uint64
}

func newPolicy(nodes map[key.NodePublic]string) *policy {
	p := &policy{servers: make(map[key.NodePublic]*usage, len(nodes))}
	for node, id := range nodes {
		p.servers[node] = &usage{id: id}
	}
	return p
}

// Check each complete SendPacket after upstream DERP authentication.
// Count admitted payload bytes, even if the destination is offline.
func (p *policy) allow(src, dst key.NodePublic, size int) bool {
	from, to := p.servers[src], p.servers[dst]
	if from == nil && to == nil {
		p.denied.Add(1)
		return false
	}
	if from != nil {
		from.out.Add(uint64(size))
	}
	if to != nil {
		to.in.Add(uint64(size))
	}
	return true
}

// Report nonempty intervals without logging client keys or packet contents.
func (p *policy) report() {
	for _, u := range p.servers {
		in, out := u.in.Swap(0), u.out.Swap(0)
		if in != 0 || out != 0 {
			log.Printf("server=%s admitted_in_bytes=%d admitted_out_bytes=%d", u.id, in, out)
		}
	}
	if n := p.denied.Swap(0); n != 0 {
		log.Printf("denied_packets=%d", n)
	}
}
