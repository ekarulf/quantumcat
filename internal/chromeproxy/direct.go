package chromeproxy

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/tailscale/tailcat"
	"golang.org/x/net/http/httpguts"
)

// serveDirect handles one request on an already authorized home path. The
// caller revokes ctx when this path is lost. Nothing here retries or falls
// back to another route after reading even one byte from the browser.
func serveDirect(ctx context.Context, client net.Conn, verify func(context.Context) bool, onConnected func()) {
	dialer := directDialer(ctx)
	if dialer == nil {
		// No approved network. Do not even resolve the destination.
		client.Close()
		return
	}
	p := directProxy{lookup: net.DefaultResolver.LookupNetIP, dial: dialer.DialContext}
	p.serve(ctx, client, verify, onConnected)
}

type directProxy struct {
	lookup func(context.Context, string, string) ([]netip.Addr, error)
	dial   func(context.Context, string, string) (net.Conn, error)
}

const directHeaderLimit = 32 << 10

func (p directProxy) serve(ctx context.Context, client net.Conn, verify func(context.Context) bool, onConnected func()) {
	defer client.Close()
	stopClient := context.AfterFunc(ctx, func() { client.Close() })
	defer stopClient()
	setup, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	deadline, _ := setup.Deadline()
	if verify == nil || setup.Err() != nil || client.SetDeadline(deadline) != nil {
		return
	}
	fail := func(code int) {
		fmt.Fprintf(client, "HTTP/1.1 %d %s\r\nConnection: close\r\nContent-Length: 0\r\n\r\n", code, http.StatusText(code))
	}
	reader := bufio.NewReaderSize(client, directHeaderLimit)
	req, err := readDirectRequest(reader)
	if err != nil {
		fail(http.StatusBadRequest)
		return
	}
	stillHome := func() bool {
		return setup.Err() == nil && verify(setup) && setup.Err() == nil
	}
	// A slow browser may have outlived the proof from accept time. Require
	// fresh evidence before disclosing the hostname to the system resolver.
	if !stillHome() {
		fail(http.StatusForbidden)
		return
	}
	target, err := p.destination(setup, req)
	if err != nil || !stillHome() {
		fail(http.StatusForbidden)
		return
	}
	// Dial exactly the validated numeric address. Never hand the original
	// name to a transport that could resolve again or use an ambient proxy.
	server, err := p.dial(setup, "tcp4", target.String())
	if err != nil {
		fail(http.StatusBadGateway)
		return
	}
	defer server.Close()
	stopServer := context.AfterFunc(ctx, func() { server.Close() })
	defer stopServer()
	if !stillHome() {
		fail(http.StatusForbidden)
		return
	}
	if onConnected != nil {
		onConnected()
	}
	if req.Method == http.MethodConnect {
		if _, err := io.WriteString(client, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
			return
		}
		// Preserve any TLS bytes that arrived with the CONNECT headers.
		if server.SetDeadline(deadline) != nil {
			return
		}
		if _, err := io.CopyN(server, reader, int64(reader.Buffered())); err != nil {
			return
		}
		if client.SetDeadline(time.Time{}) != nil || server.SetDeadline(time.Time{}) != nil {
			return
		}
		tailcat.ProxyConns(client, server)
		return
	}
	// One HTTP exchange per connection. Re-serialize framing in both
	// directions. Never forward a second request or follow redirects.
	end := time.Now().Add(90 * time.Second)
	if client.SetDeadline(end) != nil || server.SetDeadline(end) != nil || req.Write(server) != nil {
		fail(http.StatusBadGateway)
		return
	}
	upstream := bufio.NewReaderSize(server, directHeaderLimit)
	head, fields, err := directHead(upstream)
	if err != nil {
		fail(http.StatusBadGateway)
		return
	}
	resp, err := http.ReadResponse(bufio.NewReader(io.MultiReader(bytes.NewReader(head), upstream)), req)
	if err != nil || resp.StatusCode < 200 || resp.StatusCode > 599 || resp.ProtoMajor != 1 {
		fail(http.StatusBadGateway)
		return
	}
	stripDirectHeaders(resp.Header, fields)
	resp.Status = ""
	resp.Close = true
	resp.Trailer = nil
	_ = resp.Write(client)
}

var errDirectRequest = errors.New("invalid direct proxy request")

// Inspect framing before net/http normalizes duplicate lengths, transfer
// encodings, line folding, Host fields and Connection: close nominations.
func directHead(reader *bufio.Reader) ([]byte, http.Header, error) {
	var head []byte
	fields := make(http.Header)
	for lineNo := 0; ; lineNo++ {
		line, err := reader.ReadSlice('\n')
		if err != nil || lineNo > 256 || len(head)+len(line) > directHeaderLimit ||
			!bytes.HasSuffix(line, []byte("\r\n")) || bytes.ContainsRune(line[:len(line)-2], '\r') {
			return nil, nil, errDirectRequest
		}
		head = append(head, line...)
		if len(line) == 2 {
			break
		}
		if lineNo == 0 {
			continue
		}
		name, value, ok := strings.Cut(string(line[:len(line)-2]), ":")
		if !ok || strings.Contains(name, "_") || !httpguts.ValidHeaderFieldName(name) ||
			!httpguts.ValidHeaderFieldValue(value) {
			return nil, nil, errDirectRequest
		}
		fields.Add(name, strings.Trim(value, " \t"))
	}
	if len(fields["Content-Length"])+len(fields["Transfer-Encoding"]) > 1 ||
		(fields["Content-Length"] != nil && fields.Get("Content-Length") == "") {
		return nil, nil, errDirectRequest
	}
	return head, fields, nil
}

func readDirectRequest(reader *bufio.Reader) (*http.Request, error) {
	head, fields, err := directHead(reader)
	if err != nil || len(fields["Host"]) != 1 || fields["Transfer-Encoding"] != nil ||
		fields["Trailer"] != nil || fields["Upgrade"] != nil || fields["Expect"] != nil {
		return nil, errDirectRequest
	}
	host, length := fields.Get("Host"), fields.Get("Content-Length")
	r, err := http.ReadRequest(bufio.NewReader(bytes.NewReader(head)))
	if err != nil || r.Proto != "HTTP/1.1" || host == "" || !strings.EqualFold(host, r.URL.Host) ||
		r.URL.User != nil || strings.ContainsAny(r.RequestURI, "#\\") ||
		r.ContentLength < 0 || r.ContentLength > 16<<20 ||
		(length != "" && length != strconv.FormatInt(r.ContentLength, 10)) {
		return nil, errDirectRequest
	}
	switch r.Method {
	case http.MethodConnect, http.MethodGet, http.MethodHead:
		if r.ContentLength != 0 {
			return nil, errDirectRequest
		}
	case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete, http.MethodOptions:
		if r.ContentLength > 0 {
			r.Body = io.NopCloser(io.LimitReader(reader, r.ContentLength))
		}
	default:
		return nil, errDirectRequest
	}
	stripDirectHeaders(r.Header, fields)
	r.Close = true
	return r, nil
}

func stripDirectHeaders(h, fields http.Header) {
	for _, key := range []string{"Connection", "Proxy-Connection"} {
		for _, value := range fields[key] {
			for field := range strings.SplitSeq(value, ",") {
				h.Del(strings.TrimSpace(field))
			}
		}
	}
	for _, name := range []string{"Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authenticate",
		"Proxy-Authentication-Info", "Proxy-Authorization", "Te", "Trailer", "Transfer-Encoding",
		"Upgrade", "Content-Length"} {
		h.Del(name)
	}
}

func (p directProxy) destination(ctx context.Context, req *http.Request) (netip.AddrPort, error) {
	bad := netip.AddrPort{}
	host, port, explicit := strings.Cut(req.URL.Host, ":")
	dst := uint16(80)
	if req.Method == http.MethodConnect {
		if port != "443" || req.RequestURI != req.URL.Host {
			return bad, errDirectRequest
		}
		dst = 443
	} else if req.URL.Scheme != "http" || req.URL.Opaque != "" || (explicit && port != "80") {
		return bad, errDirectRequest
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		if !publicDirectIP(addr) {
			return bad, errDirectRequest
		}
		return netip.AddrPortFrom(addr, dst), nil
	}
	if !directDNSName(host) || ctx.Err() != nil {
		return bad, errDirectRequest
	}
	// Fixed IPv4 scope avoids IPv6 LAN and transition addresses. A rooted
	// name avoids local DNS search suffixes. Reject mixed private answers.
	answers, err := p.lookup(ctx, "ip4", host+".")
	if err != nil || len(answers) == 0 {
		return bad, errDirectRequest
	}
	for _, addr := range answers {
		if !publicDirectIP(addr.Unmap()) {
			return bad, errDirectRequest
		}
	}
	return netip.AddrPortFrom(answers[0].Unmap(), dst), nil
}

func directDNSName(host string) bool {
	if len(host) > 253 || !strings.Contains(host, ".") {
		return false
	}
	var last string
	for label := range strings.SplitSeq(host, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
		last = label
	}
	last = strings.ToLower(last)
	switch last {
	case "local", "localhost", "localdomain", "internal", "arpa", "lan", "home", "onion", "invalid", "test":
		return false
	}
	return last[0] >= 'a' && last[0] <= 'z'
}

// IANA IPv4 Special-Purpose registry beyond private, loopback, link-local
// and multicast. Include the Azure platform service virtual address.
var specialDirectIPs = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("168.63.129.16/32"), netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("192.31.196.0/24"),
	netip.MustParsePrefix("192.52.193.0/24"), netip.MustParsePrefix("192.88.99.0/24"),
	netip.MustParsePrefix("192.175.48.0/24"), netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
}

func publicDirectIP(ip netip.Addr) bool {
	if !ip.Is4() || !ip.IsGlobalUnicast() || ip.IsPrivate() {
		return false
	}
	for _, prefix := range specialDirectIPs {
		if prefix.Contains(ip) {
			return false
		}
	}
	return true
}
