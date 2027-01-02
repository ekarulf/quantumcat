package mobile

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"os"
	"runtime"

	"github.com/ekarulf/quantumcat/internal/config"
	"github.com/ekarulf/quantumcat/internal/protocol"
	"github.com/tailscale/tailcat"
)

// Peer contains only material safe to display and export. Descriptor is the
// canonical wire-compatible .qpeer JSON, never an identity file.
type Peer struct {
	Name       string `json:"name"`
	PeerID     string `json:"peerID"`
	Address    string `json:"address"`
	Descriptor []byte `json:"descriptor"`
}

// Only Go tests and the bridge test harness opt in. The apps and packet
// extensions reject descriptors that turn off relay TLS.
var allowLoopbackTestRelay bool

func describe(p config.Peer, address string) (Peer, error) {
	data, err := json.Marshal(p)
	if err != nil {
		return Peer{}, err
	}
	return Peer{p.Name, p.PeerID, address, data}, nil
}

func Local(public []byte) (Peer, error) {
	name := "iphone"
	if runtime.GOOS == "darwin" {
		name = "mac"
	}
	p := config.Peer{Version: config.PeerVersion, Name: name, PeerID: protocol.ID(public).String(), PublicKey: public}
	if err := p.Validate(); err != nil {
		return Peer{}, err
	}
	return describe(p, "")
}

func parse(data []byte) (config.Peer, netip.Addr, error) {
	return parseDescriptor(data, false)
}

func parseDescriptor(data []byte, fileImport bool) (config.Peer, netip.Addr, error) {
	var p config.Peer
	var zero netip.Addr
	if len(data) > config.MaxFile {
		return p, zero, errors.New("server descriptor exceeds 128 KiB")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	// Accept future .qpeer fields. Only recognized public fields survive
	// canonicalization, and the input must still be exactly one descriptor.
	if err := dec.Decode(&p); err != nil || dec.Decode(new(any)) != io.EOF {
		return p, zero, errors.New("invalid .qpeer file")
	}
	if fileImport {
		// A copied descriptor can't opt the device into relay map requests.
		p.Relay = nil
	} else if r := p.Relay; r != nil && (r.Origin != "" || (r.Network != "qcat" && r.Network != "tailcat")) {
		return p, zero, errors.New("unsupported relay map provider")
	}
	if err := p.Validate(); err != nil {
		return p, zero, err
	}
	if p.Endpoint == "" {
		return p, zero, errors.New("missing endpoint, import the file exported by qcat serve")
	}
	ci, err := tailcat.ParseAddr(p.Endpoint)
	if err != nil {
		return p, zero, err
	}
	if len(ci.Region) == 0 && ci.RegionID == 0 {
		return p, zero, errors.New("server descriptor has no DERP region")
	}
	for _, region := range ci.Region {
		if len(region.Nodes) == 0 {
			return p, zero, errors.New("empty DERP region in server descriptor")
		}
		for _, node := range region.Nodes {
			if node.InsecureForTests && !(allowLoopbackTestRelay && node.HostName == "127.0.0.1" &&
				node.IPv4 == "127.0.0.1" && node.IPv6 == "none") {
				return p, zero, errors.New("server descriptor disables relay TLS verification")
			}
		}
	}
	return p, tailcat.NodeAddress(ci.ServerPublic.NodePublic), nil
}

func ParseServer(data []byte) (Peer, error) {
	p, addr, err := parse(data)
	if err != nil {
		return Peer{}, err
	}
	return describe(p, addr.String())
}

// ImportServer accepts a new file, pasted JSON or managed descriptor. Use
// ParseServer to preserve the relay policy on saved and discovered peers.
func ImportServer(data []byte) (Peer, error) {
	p, addr, err := parseDescriptor(data, true)
	if err != nil {
		return Peer{}, err
	}
	return describe(p, addr.String())
}

func readPin(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() > config.MaxFile {
		return nil, errors.New("invalid server pairing")
	}
	return io.ReadAll(io.LimitReader(f, config.MaxFile+1))
}
