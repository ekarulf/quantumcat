package chromeproxy

import (
	"fmt"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const timelineLimit = 200

// Timeline holds one VPN run, including any changes of network. Its zero
// value is ready for use. Times are relative to the first event, even when
// that event has rolled out of the window.
type Timeline struct {
	mu      sync.Mutex
	start   time.Time
	entries [timelineLimit]timelineEntry
	oldest  int
	size    int
	streams atomic.Uint64
}

type timelineEntry struct {
	ms   int64
	text string
}

// Only fixed labels and locally generated counters, slot numbers and status
// codes belong here. Never pass a request, address, descriptor or error text.
func (t *Timeline) add(text string) {
	if t == nil || len(text) == 0 || len(text) > 160 || strings.ContainsAny(text, "\x00\r\n") {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	now := time.Now()
	if t.start.IsZero() {
		t.start = now
	}
	i := (t.oldest + t.size) % timelineLimit
	t.entries[i] = timelineEntry{now.Sub(t.start).Milliseconds(), text}
	if t.size == timelineLimit {
		t.oldest = (t.oldest + 1) % timelineLimit
	} else {
		t.size++
	}
}

// String takes a snapshot in arrival order. Format outside the lock so the
// diagnostics view does not hold up proxy traffic.
func (t *Timeline) String() string {
	if t == nil {
		return ""
	}
	t.mu.Lock()
	entries := make([]timelineEntry, t.size)
	n := copy(entries, t.entries[t.oldest:])
	copy(entries[n:], t.entries[:t.oldest])
	t.mu.Unlock()
	var out strings.Builder
	for i, e := range entries {
		if i != 0 {
			out.WriteByte('\n')
		}
		fmt.Fprintf(&out, "+%d.%03ds  %s", e.ms/1000, e.ms%1000, e.text)
	}
	return out.String()
}

func (d *Diagnostics) timeline() *Timeline {
	if d == nil {
		return nil
	}
	return d.Timeline
}

// A stream number only relates events inside this run. In particular it
// carries no information about a TCP endpoint, app, server key or user.
type streamTrace struct {
	log    *Timeline
	prefix string
}

func (d *Diagnostics) newStream() streamTrace {
	t := d.timeline()
	if t == nil {
		return streamTrace{}
	}
	s := streamTrace{t, "Stream " + strconv.FormatUint(t.streams.Add(1), 10) + " · "}
	s.event("Local proxy accepted")
	return s
}

func (s streamTrace) event(text string) {
	if s.log != nil {
		s.log.add(s.prefix + text)
	}
}

func serverLabel(slot int64) string {
	if slot == 0 {
		return "Home server"
	}
	return "Server " + strconv.FormatInt(slot, 10)
}
