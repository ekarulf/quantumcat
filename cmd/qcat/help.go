package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/ekarulf/quantumcat/internal/version"
)

var commandForms = []struct{ name, args string }{
	{"identity init", "[--name NAME] [--provider software|secure-enclave]"},
	{"identity show", ""},
	{"peer add", "NAME FILE.qpeer"},
	{"peer list", ""},
	{"peer show", "NAME"},
	{"peer remove", "NAME"},
	{"serve", "[OPTIONS]"},
	{"forward", "[--verbose] [--json] [--exit-on-stdin-close] PEER LOCALPORT:HOST:PORT"},
	{"forward", "--udp [--verbose] [--json] [--exit-on-stdin-close] [--udp-idle-timeout 2m] PEER LOCALPORT:TUNNELPORT"},
	{"socks", "[--verbose] [--listen 127.0.0.1:1080] PEER"},
	{"connect", "[--verbose] PEER PORT"},
	{"status", ""},
	{"down", "[PEER|RUNTIME]"},
	{"debug", ""},
	{"version", ""},
}

// A group such as "peer" lists its subcommands in the same order as global help.
func usageFor(topic string) string {
	var b strings.Builder
	if topic == "" {
		fmt.Fprintf(&b, "QuantumCat %s — authenticated point-to-point networking\n\n", version.Current().Short())
	}
	for _, form := range commandForms {
		if topic != "" && form.name != topic && !strings.HasPrefix(form.name, topic+" ") {
			continue
		}
		fmt.Fprintf(&b, "qcat [--config DIR] %s", form.name)
		if form.args != "" {
			fmt.Fprintf(&b, " %s", form.args)
		}
		b.WriteByte('\n')
	}
	if topic == "" {
		b.WriteString("\nUse qcat help COMMAND for its flags. Flags precede positional arguments.\n")
		b.WriteString("Pair identity show output out of band; serve --export includes public reachability.\n")
		b.WriteString("Ctrl-C closes the tunnel.\n")
	}
	return b.String()
}

type commandFlags struct{ *flag.FlagSet }

func flags(name string) *commandFlags {
	f := flag.NewFlagSet(name, flag.ContinueOnError)
	// main reports parse errors once. Explicit help goes to stdout.
	f.SetOutput(io.Discard)
	f.Usage = func() {}
	return &commandFlags{f}
}

func (f *commandFlags) Parse(args []string) error {
	err := f.FlagSet.Parse(args)
	if errors.Is(err, flag.ErrHelp) {
		if f.Name() == "qcat" || f.Name() == "help" {
			fmt.Print(usageFor(""))
		} else {
			fmt.Print(usageFor(f.Name()))
			f.SetOutput(os.Stdout)
			f.PrintDefaults()
		}
	}
	return err
}
