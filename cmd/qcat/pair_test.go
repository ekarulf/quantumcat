package main

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ekarulf/quantumcat/internal/config"
)

func TestPairPrompt(t *testing.T) {
	for _, test := range []struct {
		input string
		want  bool
	}{
		{"", false}, {"y", false}, {"\n", false}, {"n\n", false}, {"yes please\n", false},
		{"no\ny\n", false}, {"Y\r\n", true}, {"yes\n", true},
	} {
		var out bytes.Buffer
		ok, err := confirmPair(t.Context(), strings.NewReader(test.input), &out, "personal-phone")
		if err != nil || ok != test.want {
			t.Fatalf("answer %q: %v, %v", test.input, ok, err)
		}
		var client bytes.Buffer
		accepted, err := confirmJoin(t.Context(), strings.NewReader(test.input), &client, "030 210")
		if err != nil || accepted != test.want || !strings.Contains(client.String(), "030 210") || !strings.Contains(client.String(), "[y/N]") {
			t.Fatalf("client answer %q: %v, %v", test.input, accepted, err)
		}
		for _, s := range []string{"codes match", "personal-phone", "all services", "[y/N]"} {
			if !strings.Contains(out.String(), s) {
				t.Fatalf("missing %q", s)
			}
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	reader, writer := io.Pipe()
	defer reader.Close()
	defer writer.Close()
	if ok, err := confirmPair(ctx, reader, io.Discard, "phone"); ok || err == nil {
		t.Fatal("expired prompt did not abort")
	}
}

func TestPairLocalName(t *testing.T) {
	s := config.Store{Dir: t.TempDir()}
	p := config.Peer{Name: "Phone"}
	for _, tc := range []struct{ input, want string }{{"\n", "phone"}, {"my-new-phone\n", "my-new-phone"}} {
		var out bytes.Buffer
		name, err := choosePairName(t.Context(), s, p, strings.NewReader(tc.input), &out)
		if err != nil || name != tc.want || !strings.Contains(out.String(), "[phone]") {
			t.Fatal(name, err, out.String())
		}
	}
	if err := os.MkdirAll(filepath.Join(s.Dir, "peers"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(s.Dir, "peers", "phone.qpeer.revoked"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	in := io.MultiReader(strings.NewReader("phone\n"), strings.NewReader("../outside\n"), strings.NewReader("work-phone\n"))
	name, err := choosePairName(t.Context(), s, p, in, &out)
	if err != nil || name != "work-phone" || strings.Contains(out.String(), "[phone]") || strings.Count(out.String(), "Local name") != 3 {
		t.Fatal(name, err, out.String())
	}
	if _, err := choosePairName(t.Context(), s, p, strings.NewReader(""), io.Discard); err == nil {
		t.Fatal("EOF accepted as a name")
	}
}

func TestPairCommandBoundaries(t *testing.T) {
	s := config.Store{Dir: t.TempDir()}
	if checkServing(s) == nil {
		t.Fatal("accepted stopped server")
	}
	if err := checkAlias(s, "phone"); err != nil {
		t.Fatal(err)
	}
	if checkAlias(s, "../outside") == nil {
		t.Fatal("accepted invalid alias")
	}
	if err := os.MkdirAll(filepath.Join(s.Dir, "peers"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(s.Dir, "peers", "phone.qpeer.revoked"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	if checkAlias(s, "phone") == nil {
		t.Fatal("accepted alias that could not be revoked")
	}
	for _, args := range [][]string{{"pair", "one", "two"}, {"pair", ""}, {"join"}, {"join", "invalid name"}, {"join", "test", "secret"}, {"join", "--device", "bad\n", "test"}} {
		if run(t.Context(), append([]string{"--config", s.Dir}, args...)) == nil {
			t.Fatal("accepted invalid arguments")
		}
	}
	if err := editPeers(t.Context(), s, "peer add", []string{"test", "https://example.org/#pair=private"}); err == nil || !strings.Contains(err.Error(), "qcat join") || strings.Contains(err.Error(), "=private") {
		t.Fatal("unexpected invitation handling")
	}
}
