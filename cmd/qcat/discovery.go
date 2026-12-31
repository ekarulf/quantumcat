package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/ekarulf/quantumcat/internal/config"
	"github.com/ekarulf/quantumcat/internal/discovery"
	"github.com/ekarulf/quantumcat/internal/protocol"
	"github.com/ekarulf/quantumcat/internal/transport"
	"github.com/skip2/go-qrcode"
	"github.com/tailscale/tailcat"
	"golang.org/x/term"
)

func discoveryFlag(f *commandFlags) *string {
	return f.String("discovery-url", discovery.DefaultOrigin, "HTTPS origin of the trusted discovery service")
}

// showQR checks a live registration without changing or refreshing it. Never
// advertise a record for another installation of the same identity.
func showQR(ctx context.Context, source storeOptions, args []string) error {
	f := flags("qr")
	origin := discoveryFlag(f)
	if err := f.Parse(args); err != nil {
		return err
	}
	if f.NArg() > 1 || f.NArg() == 1 && f.Arg(0) == "" {
		return errors.New("qr takes at most one non-empty server name")
	}
	pin, err := qrServer(ctx, source, f.Arg(0))
	if err != nil {
		return err
	}
	link, err := discovery.URL(*origin, protocol.ID(pin.pub).String())
	if err != nil {
		return err
	}
	p, err := discovery.Fetch(ctx, link)
	if err != nil {
		return err
	}
	if !pin.matches(p) {
		return errors.New("discovery record does not match the saved server keys")
	}
	return writeLink(os.Stdout, link, true)
}

type qrPin struct {
	pub  []byte
	keys protocol.Keys
}

func qrServer(ctx context.Context, source storeOptions, name string) (qrPin, error) {
	if name != "" {
		s, err := source.open(ctx)
		if err != nil {
			return qrPin{}, err
		}
		defer s.close()
		p, err := s.Peer(name)
		if err != nil {
			return qrPin{}, err
		}
		return peerPin(p)
	}
	s, err := source.standalone(ctx, true)
	if err != nil {
		return qrPin{}, err
	}
	i, _, meta, closeIdentity, err := s.Identity(ctx)
	if err != nil {
		return qrPin{}, err
	}
	defer closeIdentity()
	pub, err := i.PublicKey(ctx)
	return qrPin{pub, transport.Keys(meta.Node)}, err
}

func peerPin(p config.Peer) (qrPin, error) {
	if p.Endpoint == "" {
		return qrPin{}, errors.New("a server pairing with public transport keys is required")
	}
	ci, err := tailcat.ParseAddr(p.Endpoint)
	if err != nil {
		return qrPin{}, err
	}
	return qrPin{p.PublicKey, protocol.Keys{WG: ci.ServerPublic.Raw32(), Disco: ci.ServerDiscoPublic.Raw32()}}, nil
}

func (pin qrPin) matches(p config.Peer) bool {
	other, err := peerPin(p)
	return err == nil && bytes.Equal(pin.pub, other.pub) && pin.keys == other.keys
}

// A heartbeat can run for days. Report changes in availability without
// logging the stable peer URL on every refresh or transient failure.
func discoveryReporter(w io.Writer, link string, qr bool) func(error) {
	shown, retrying := false, false
	return func(err error) {
		if err != nil {
			if !retrying {
				var limit *discovery.RateLimitError
				if errors.As(err, &limit) {
					fmt.Fprintln(w, "qcat:", limit)
				} else {
					fmt.Fprintln(w, "qcat: discovery update failed, retrying")
				}
			}
			retrying = true
			return
		}
		if !shown {
			fmt.Fprintln(w, "qcat: published server link")
			if err := writeLink(w, link, qr); err != nil {
				fmt.Fprintln(w, "qcat: could not display the link. Try qcat qr in a wider terminal.")
			}
			shown = true
		} else if retrying {
			fmt.Fprintln(w, "qcat: discovery registration refreshed")
		}
		retrying = false
	}
}

func writeLink(w io.Writer, link string, showCode bool) error {
	if _, err := fmt.Fprintln(w, link); err != nil || !showCode {
		return err
	}
	qr, err := qrcode.New(link, qrcode.Medium)
	if err != nil {
		return err
	}
	// Two modules per row keep the code square in a terminal. Explicit dark
	// ink on white preserves the quiet zone even with a dark theme.
	code := qr.ToSmallString(true)
	if f, ok := w.(*os.File); ok && term.IsTerminal(int(f.Fd())) {
		if cols, _, err := term.GetSize(int(f.Fd())); err == nil && cols > 0 && cols < len(qr.Bitmap()) {
			return fmt.Errorf("QR code needs at least %d terminal columns", len(qr.Bitmap()))
		}
		if os.Getenv("NO_COLOR") == "" && os.Getenv("TERM") != "dumb" {
			code = "\x1b[30;107m" + strings.ReplaceAll(strings.TrimSuffix(code, "\n"), "\n", "\x1b[0m\n\x1b[30;107m") + "\x1b[0m\n"
		}
	}
	_, err = io.WriteString(w, code)
	return err
}
