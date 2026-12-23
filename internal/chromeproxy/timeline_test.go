package chromeproxy

import (
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

func TestTimelineRetention(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var log *Timeline
		log.add("ignored")
		if log.String() != "" {
			t.Fatal("unexpected nil timeline")
		}
		log = new(Timeline)
		log.add("")
		log.add("bad\nline")
		log.add("bad\x00line")
		log.add(strings.Repeat("x", 161))
		if log.String() != "" {
			t.Fatal("malformed labels accepted")
		}
		for i := range 415 {
			log.add(fmt.Sprintf("Event %d", i))
			if i == 0 && log.String() != "+0.000s  Event 0" {
				t.Fatal("first event was not the time origin")
			}
			time.Sleep(10 * time.Millisecond)
		}
		report := log.String()
		lines := strings.Split(report, "\n")
		if len(lines) != 200 || log.String() != report {
			t.Fatal("snapshot changed retention")
		}
		for i, line := range lines {
			n := i + 215
			if line != fmt.Sprintf("+%d.%03ds  Event %d", n/100, (n%100)*10, n) {
				t.Fatalf("bad entry %q", line)
			}
		}
	})
}

func TestTimelineConcurrentReads(t *testing.T) {
	var log Timeline
	var group sync.WaitGroup
	for worker := range 8 {
		group.Go(func() {
			for i := range 50 {
				log.add(fmt.Sprintf("Event %d.%d", worker, i))
				if i%10 == 0 {
					checkChronology(t, log.String())
				}
			}
		})
	}
	group.Wait()
	checkChronology(t, log.String())
	if n := strings.Count(log.String(), "\n") + 1; n != 200 {
		t.Errorf("after concurrent writes got %d lines", n)
	}
}

func checkChronology(t *testing.T, text string) {
	t.Helper()
	var prior time.Duration
	for _, line := range strings.Split(text, "\n") {
		stamp, label, _ := strings.Cut(line, "  ")
		elapsed, err := time.ParseDuration(stamp)
		if err != nil || elapsed < prior || !strings.HasPrefix(label, "Event ") {
			t.Errorf("invalid timeline entry %q", line)
			return
		}
		prior = elapsed
	}
}

func TestTimelineRouteChange(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var log Timeline
		log.add("VPN established")
		for i := range 2 {
			d := &Diagnostics{Timeline: &log}
			browser, frontend := net.Pipe()
			time.Sleep(time.Second)
			forward(WithDiagnostics(t.Context(), d), frontend, nil)
			browser.Close()
			if d.Snapshot().NoPeer != 1 {
				t.Fatal("route counters did not reset")
			}
			if i == 0 {
				log.add("Network changed")
			}
		}
		log.add("VPN stopped")
		want := strings.Join([]string{
			"+0.000s  VPN established",
			"+1.000s  Stream 1 · Local proxy accepted",
			"+1.000s  Stream 1 · No eligible route",
			"+1.000s  Network changed",
			"+2.000s  Stream 2 · Local proxy accepted",
			"+2.000s  Stream 2 · No eligible route",
			"+2.000s  VPN stopped",
		}, "\n")
		if got := log.String(); got != want {
			t.Fatalf("unexpected timeline:\n%s", got)
		}
		if next := new(Timeline); next.String() != "" {
			t.Fatal("new run retained the last run's history")
		}
	})
}

func TestTimelineOverlappingStreams(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		d := &Diagnostics{Timeline: new(Timeline)}
		ctx := WithDiagnostics(t.Context(), d)
		browser, local := net.Pipe()
		defer browser.Close()
		upstream, server := net.Pipe()
		defer server.Close()
		go forward(ctx, local, []Peer{slotPeer{diagnosticPeer{conn: upstream}, 1}})
		go func() {
			_, _ = io.WriteString(browser, "unrecorded")
		}()
		if _, err := io.CopyN(io.Discard, server, 10); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		next, other := net.Pipe()
		defer next.Close()
		forward(ctx, other, nil)
		server.Close()
		synctest.Wait()
		if got := d.Timeline.String(); !strings.Contains(got, "Stream 2 · No eligible route") ||
			!strings.HasSuffix(got, "Stream 1 · Closed without a reply") || strings.Contains(got, "unrecorded") {
			t.Fatalf("stream correlation or privacy failure:\n%s", got)
		}
	})
}
