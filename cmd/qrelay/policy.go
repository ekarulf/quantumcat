package main

import (
	"log"
	"sync/atomic"
	"time"

	"tailscale.com/types/key"
)

// Static pins never change. A packet sees one immutable registry snapshot,
// including packets on connections established before a policy update.
type policy struct {
	servers    map[key.NodePublic]*usage
	registry   atomic.Pointer[registryGrants]
	registered usage
	denied     atomic.Uint64
	forwarded  atomic.Uint64
}

type registryGrants struct {
	nodes   map[key.NodePublic]bool
	expires time.Time
}

func (p *policy) publishRegistry(nodes map[key.NodePublic]bool, checked time.Time) {
	p.registry.Store(&registryGrants{nodes: nodes, expires: checked.Add(registryLifetime)})
}

type usage struct {
	id      string
	in, out atomic.Uint64
}

func newPolicy(nodes map[key.NodePublic]string) *policy {
	p := &policy{servers: make(map[key.NodePublic]*usage, len(nodes))}
	p.registered.id = "registry"
	for node, id := range nodes {
		p.servers[node] = &usage{id: id}
	}
	return p
}

// Check each complete SendPacket after upstream DERP authentication.
// Count admitted payload bytes, even if the destination is offline.
func (p *policy) allow(src, dst key.NodePublic, size int) bool {
	return p.admit(src, dst, size, false)
}

// Recheck the original endpoints against the receiving relay's current
// snapshot. Only the originating relay accounts per-server payload bytes.
func (p *policy) allowForward(src, dst key.NodePublic, size int) bool {
	return p.admit(src, dst, size, true)
}

func (p *policy) admit(src, dst key.NodePublic, size int, forwarded bool) bool {
	from, to := p.servers[src], p.servers[dst]
	// Enforce the deadline here too. A refresh can be waiting on the
	// network or disk when a grant expires. Static pins need no clock read.
	if g := p.registry.Load(); g != nil {
		out, in := from == nil && g.nodes[src], to == nil && g.nodes[dst]
		if (out || in) && time.Now().Before(g.expires) {
			if out {
				from = &p.registered
			}
			if in {
				to = &p.registered
			}
		}
	}
	if from == nil && to == nil {
		p.denied.Add(1)
		return false
	}
	if forwarded {
		p.forwarded.Add(1)
		return true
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
func (u *usage) report() {
	in, out := u.in.Swap(0), u.out.Swap(0)
	if in != 0 || out != 0 {
		log.Printf("server=%s admitted_in_bytes=%d admitted_out_bytes=%d", u.id, in, out)
	}
}

func (p *policy) report() {
	if n := p.forwarded.Swap(0); n != 0 {
		log.Printf("mesh_admitted_packets=%d", n)
	}
	p.registered.report()
	for _, u := range p.servers {
		u.report()
	}
	if n := p.denied.Swap(0); n != 0 {
		log.Printf("denied_packets=%d", n)
	}
}
