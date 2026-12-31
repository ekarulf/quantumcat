package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"runtime"
	"strings"

	"github.com/ekarulf/quantumcat/internal/version"
)

var commandForms = []struct{ name, args string }{
	{"identity init", "[--name NAME] [--provider software|secure-enclave]"},
	{"identity show", ""},
	{"peer add", "NAME FILE.qpeer"},
	{"peer add", "NAME HTTPS_URL"},
	{"peer list", ""},
	{"peer show", "NAME"},
	{"peer remove", "NAME"},
	{"serve", "[OPTIONS]"},
	{"qr", "[--discovery-url ORIGIN] [NAME]"},
	{"pair", "[--discovery-url ORIGIN] [CLIENT_NAME]"},
	{"join", "[--discovery-url ORIGIN] [--device LABEL] SERVER_NAME"},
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
		config := "--config DIR"
		if runtime.GOOS == "darwin" {
			switch form.name {
			case "identity show", "peer list", "peer show", "qr", "connect", "forward", "socks", "status", "down":
				config += " | --app"
			}
		}
		fmt.Fprintf(&b, "qcat [%s] %s", config, form.name)
		if form.args != "" {
			fmt.Fprintf(&b, " %s", form.args)
		}
		b.WriteByte('\n')
	}
	if topic == "" {
		b.WriteString("\nUse qcat help COMMAND for its flags. Flags precede positional arguments.\n")
		if runtime.GOOS == "darwin" {
			b.WriteString("In QuantumCat under This Mac, allow qcat CLI access and choose whether to use the app’s peers and keys by default.\n")
			b.WriteString("Use --app or QCAT_USE_APP=1 for the Mac identity, --app=false or QCAT_USE_APP=0 for standalone.\n")
			b.WriteString("Manage app pairings in QuantumCat. --config DIR selects a standalone store.\n")
			b.WriteString("Status and down apply only to CLI sessions for the selected store. They leave the VPN alone.\n")
		}
		b.WriteString("Pair identity show output out of band. The serve --export file includes public reachability.\n")
		b.WriteString("Use serve --qr to publish a signed discovery link and display it as a QR code.\n")
		b.WriteString("Use pair on a running discovery server and join on a new client to authorize one device.\n")
		b.WriteString("Ctrl-C closes the tunnel.\n")
	}
	switch topic {
	case "peer add":
		b.WriteString("\nUse a trusted file or the full HTTPS link shown by the server. Verify the peer ID before adding it.\n")
		b.WriteString("Adding a peer also authorizes it to access services you serve from this store.\n")
		b.WriteString("A link imports a verified snapshot. The server must separately authorize this client.\n")
	case "serve":
		b.WriteString("\nDiscovery is off by default. Anyone with the link can retrieve the public server keys and relay route.\n")
		b.WriteString("The server refreshes its record hourly. It expires after 30 days without renewal. Clean shutdown attempts immediate removal.\n")
		b.WriteString("The QR code and link go to stderr. The public descriptor stays on stdout.\n")
	case "pair":
		b.WriteString("\nWith serve --discover running, open a private two-minute invitation from a second terminal.\n")
		b.WriteString("Choose the local client name at the prompt or supply CLIENT_NAME in advance.\n")
		b.WriteString("Compare all six digits. Both devices must confirm before access to all published services is granted.\n")
		b.WriteString("Choose Codes match in QuantumCat or answer y in qcat join. Approve here with y. Either side can confirm first.\n")
	case "join":
		b.WriteString("\nPaste the one-use link from qcat pair at the prompt. Answer y only if all six digits match the server.\n")
		b.WriteString("Both terminals must confirm. Either side can confirm first. Press Enter to decline.\n")
		b.WriteString("The server receives your public identity and device label. Saving a peer authorizes it for services you serve from this store.\n")
	case "qr":
		b.WriteString("\nDisplay the verified discovery link and QR code for this standalone server or a paired server named NAME.\n")
		b.WriteString("The server must be running with serve --discover or --qr. This command does not publish or refresh a record.\n")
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
