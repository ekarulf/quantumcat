package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/ekarulf/quantumcat/internal/config"
	"github.com/ekarulf/quantumcat/internal/control"
	"github.com/ekarulf/quantumcat/internal/discovery"
	"github.com/ekarulf/quantumcat/internal/transport"
	"golang.org/x/term"
)

func checkServing(s config.Store) error {
	info, err := control.Query(s.Dir, "serve", "info")
	if err != nil {
		return err
	}
	if info["serve"] == nil {
		return errors.New("start qcat serve --discover with your services in this configuration first")
	}
	return nil
}

func checkAlias(s config.Store, name string) error {
	if err := config.CheckName(name); err != nil {
		return err
	}
	if _, err := s.Peer(name); err == nil {
		return fmt.Errorf("peer %q already exists; choose another name", name)
	} else if !os.IsNotExist(err) {
		return err
	}
	// Reusing an alias with a backup would prevent a later peer remove.
	if _, err := os.Lstat(filepath.Join(s.Dir, "peers", name+".qpeer.revoked")); err == nil {
		return fmt.Errorf("peer %q has a revoked backup; choose another name", name)
	} else if !os.IsNotExist(err) {
		return err
	}
	return nil
}

func pair(ctx context.Context, source storeOptions, args []string) error {
	f := flags("pair")
	origin := discoveryFlag(f)
	if err := f.Parse(args); err != nil {
		return err
	}
	if f.NArg() > 1 || f.NArg() == 1 && f.Arg(0) == "" {
		return errors.New("pair takes at most one client name")
	}
	if !term.IsTerminal(int(os.Stdin.Fd())) || !term.IsTerminal(int(os.Stdout.Fd())) {
		return errors.New("pair requires an interactive terminal for the invitation and approval")
	}
	s, err := source.standalone(ctx, true)
	if err != nil {
		return err
	}
	if err = checkServing(s); err != nil {
		return err
	}
	alias := f.Arg(0)
	if alias != "" {
		if err = checkAlias(s, alias); err != nil {
			return err
		}
	}
	ident, _, meta, closeIdentity, err := s.Identity(ctx)
	if err != nil {
		return err
	}
	defer closeIdentity()
	ready := func(link string) error {
		fmt.Println("Scan in QuantumCat or paste into qcat join. Keep this one-use invitation private.")
		if err := writeLink(os.Stdout, link, true); err != nil {
			return err
		}
		fmt.Println("Waiting for one device (120s including approval). Press Ctrl-C to cancel.")
		return nil
	}
	approve := func(prompt context.Context, p config.Peer, code string) (bool, error) {
		peers, err := s.Peers()
		if err != nil {
			return false, err
		}
		for _, existing := range peers {
			if existing.PeerID == p.PeerID {
				return false, fmt.Errorf("device already authorized as %q", existing.Name)
			}
		}
		if prompt.Err() != nil {
			return false, prompt.Err()
		}
		if err := flushPairInput(int(os.Stdin.Fd())); err != nil {
			return false, fmt.Errorf("cannot clear pending terminal input: %w", err)
		}
		if _, err := fmt.Printf("\nPairing request\n  Device       %s (self-reported)\n  Identity     %s\n  Verify code  %s\n\nCompare all six digits with the intended device. If they differ, press Ctrl-C.\n", p.Name, p.PeerID, code); err != nil {
			return false, err
		}
		if alias == "" {
			alias, err = choosePairName(prompt, s, p, os.Stdin, os.Stdout)
			if err != nil {
				return false, err
			}
			// The response to the naming prompt must never also grant access.
			if err := flushPairInput(int(os.Stdin.Fd())); err != nil {
				return false, err
			}
		}
		ok, err := confirmPair(prompt, os.Stdin, os.Stdout, alias)
		if ok && err == nil {
			fmt.Println("Waiting for the device to confirm the code…")
		}
		return ok, err
	}
	grant := func(prompt context.Context, p config.Peer) error {
		if err := checkServing(s); err != nil {
			return err
		}
		if err := checkAlias(s, alias); err != nil {
			return err
		}
		if err := s.AddPeerContext(prompt, alias, func() (config.Peer, error) { return p, prompt.Err() }); err != nil {
			return err
		}
		fmt.Printf("Authorized %s. To revoke access, run qcat --app=false peer remove %s in this configuration.\n", alias, alias)
		return nil
	}
	return discovery.AcceptPairing(ctx, *origin, ident, transport.Keys(meta.Node), ready, approve, grant)
}

func choosePairName(ctx context.Context, s config.Store, p config.Peer, in io.Reader, out io.Writer) (string, error) {
	suggested := strings.ToLower(p.Name)
	if checkAlias(s, suggested) != nil {
		suggested = ""
	}
	hint := ""
	if suggested != "" {
		hint = " [" + suggested + "]"
	}
	for {
		if _, err := fmt.Fprintf(out, "Local name for this device%s: ", hint); err != nil {
			return "", err
		}
		name, err := pairLine(ctx, in)
		if err != nil {
			return "", err
		}
		if name == "" {
			name = suggested
		}
		if err := checkAlias(s, name); err != nil {
			fmt.Fprintln(out, err)
			continue
		}
		return name, nil
	}
}

func confirmPair(ctx context.Context, in io.Reader, out io.Writer, alias string) (bool, error) {
	if _, err := fmt.Fprintf(out, "If the codes match, allow %q to access all services published by this server? [y/N] ", alias); err != nil {
		return false, err
	}
	return readMatch(ctx, in)
}

func confirmJoin(ctx context.Context, in io.Reader, out io.Writer, code string) (bool, error) {
	if _, err := fmt.Fprintf(out, "\nVerify code  %s\nDo all six digits match the intended server? [y/N] ", code); err != nil {
		return false, err
	}
	return readMatch(ctx, in)
}

func readMatch(ctx context.Context, in io.Reader) (bool, error) {
	answer, err := pairLine(ctx, in)
	if errors.Is(err, io.EOF) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return strings.EqualFold(answer, "y") || strings.EqualFold(answer, "yes"), nil
}

// The command exits on cancellation. A terminal Read can outlive the
// deadline; only the caller checks the answer and can authorize a device.
func pairLine(ctx context.Context, in io.Reader) (string, error) {
	type input struct {
		line string
		err  error
	}
	answer := make(chan input, 1)
	go func() {
		line, err := bufio.NewReader(io.LimitReader(in, 4096)).ReadString('\n')
		answer <- input{strings.TrimSpace(line), err}
	}()
	select {
	case <-ctx.Done():
		return "", errors.New("pairing canceled or expired")
	case result := <-answer:
		if result.err != nil {
			return "", result.err
		}
		return result.line, ctx.Err()
	}
}

func join(ctx context.Context, source storeOptions, args []string) error {
	f := flags("join")
	origin := discoveryFlag(f)
	device := f.String("device", "client", "device label shown to the server operator")
	if err := f.Parse(args); err != nil {
		return err
	}
	if f.NArg() != 1 {
		return errors.New("join requires a local server name; paste the invitation at the prompt")
	}
	if err := config.CheckName(*device); err != nil {
		return err
	}
	if !term.IsTerminal(int(os.Stdin.Fd())) || !term.IsTerminal(int(os.Stderr.Fd())) {
		return errors.New("join requires an interactive terminal to compare the pairing code")
	}
	s, err := source.standalone(ctx, false)
	if err != nil {
		return err
	}
	alias := f.Arg(0)
	if err := checkAlias(s, alias); err != nil {
		return err
	}
	fmt.Fprintln(os.Stderr, "Use only an invitation from a trusted server. Saving a peer also authorizes it for services you publish from this store.")
	fmt.Fprint(os.Stderr, "Paste the private invitation from qcat pair: ")
	text, err := pairLine(ctx, os.Stdin)
	if err != nil {
		return err
	}
	if text == "" {
		return errors.New("no invitation supplied")
	}
	err = s.AddPeerContext(ctx, alias, func() (config.Peer, error) {
		ident, _, _, closeIdentity, err := s.Identity(ctx)
		if err != nil {
			return config.Peer{}, err
		}
		defer closeIdentity()
		return discovery.JoinPairing(ctx, *origin, text, ident, *device, func(prompt context.Context, code string) (bool, error) {
			// Pasting the invitation must never answer the comparison prompt.
			if err := flushPairInput(int(os.Stdin.Fd())); err != nil {
				return false, fmt.Errorf("cannot clear pending terminal input: %w", err)
			}
			ok, err := confirmJoin(prompt, os.Stdin, os.Stderr, code)
			if ok && err == nil {
				fmt.Fprintln(os.Stderr, "Waiting for server approval…")
			}
			return ok, err
		})
	})
	if err == nil {
		fmt.Printf("Paired with %s.\n", alias)
	}
	return err
}
