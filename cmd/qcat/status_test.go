package main

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestSummarizeStatusLegacyResponse(t *testing.T) {
	const peerKey = "nodekey:0000000000000000000000000000000000000000000000000000000000000001"
	const input = `{
		"BackendState": "", "TUN": false,
		"Self": {"Online": false, "Addrs": ["192.0.2.1:1000"], "Relay": "1"},
		"Peer": {"` + peerKey + `": {
			"PublicKey": "` + peerKey + `", "Online": false, "InNetworkMap": false, "InMagicSock": true,
			"Active": false, "Relay": "1", "CurAddr": "", "RxBytes": 0, "TxBytes": 9007199254740993,
			"LastWrite": "2026-12-03T19:00:00Z", "LastHandshake": "2026-12-03T19:00:01Z",
			"LastSeen": "0001-01-01T00:00:00Z"
		}}
	}`
	summary, err := summarizeStatus(map[string]json.RawMessage{"forward-udp-60001-lab": json.RawMessage(input)})
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(summary)
	if err != nil {
		t.Fatal(err)
	}
	for _, unwanted := range []string{"BackendState", "TUN", "Online", "InNetworkMap", "LastSeen", "0001-01-01"} {
		if strings.Contains(string(data), unwanted) {
			t.Errorf("unexpected %q in %s", unwanted, data)
		}
	}
	var decoded map[string]struct {
		Self map[string]json.RawMessage
		Peer map[string]map[string]json.RawMessage
	}
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatal(err)
	}
	session := decoded["forward-udp-60001-lab"]
	if got := string(session.Self["Addrs"]); got != `["192.0.2.1:1000"]` {
		t.Errorf("Self.Addrs = %s", got)
	}
	peer := session.Peer[peerKey]
	for field, want := range map[string]string{
		"PublicKey": `"` + peerKey + `"`, "InMagicSock": "true", "InEngine": "false",
		"Path": `"derp"`, "CurAddr": `""`,
		"Active": "false", "RxBytes": "0", "TxBytes": "9007199254740993",
		"LastWrite": `"2026-12-03T19:00:00Z"`, "LastHandshake": `"2026-12-03T19:00:01Z"`,
	} {
		if got := string(peer[field]); got != want {
			t.Errorf("peer %s = %q, want %q", field, got, want)
		}
	}
}

func TestSummarizeStatusPaths(t *testing.T) {
	const raw = `{"Peer":{
		"lab":{"Active":true,"InMagicSock":true,"CurAddr":"192.0.2.2:2000","Relay":"1"},
		"mini":{"Active":true,"LastWrite":"2026-12-03T19:00:00Z","InMagicSock":true,"Relay":"1"},
		"udp-relay":{"Active":true,"InMagicSock":true,"PeerRelay":"192.0.2.3:3000","Relay":"1"},
		"idle":{"Active":false,"LastWrite":"2026-12-03T19:00:00Z","InMagicSock":true,"Relay":"1"},
		"never-sent":{"LastWrite":"0001-01-01T00:00:00Z","InMagicSock":true,"Relay":"1"},
		"no-relay":{"LastWrite":"2026-12-03T19:00:00Z","InMagicSock":true},
		"engine-only":{"InEngine":true,"LastWrite":"2026-12-03T19:00:00Z","Relay":"1"}
	}}`
	summary, err := summarizeStatus(map[string]json.RawMessage{"serve": json.RawMessage(raw)})
	if err != nil {
		t.Fatal(err)
	}
	for peer, want := range map[string]string{
		"lab": "direct", "mini": "derp", "udp-relay": "peer-relay",
		"idle": "derp", "never-sent": "unknown", "no-relay": "unknown", "engine-only": "unknown",
	} {
		if got := summary["serve"].Peer[peer].Path; got != want {
			t.Errorf("%s path = %q, want %q", peer, got, want)
		}
	}
}

func TestSummarizeStatusEmptyAndInvalid(t *testing.T) {
	for _, tt := range []struct {
		input map[string]json.RawMessage
		want  string
	}{
		{map[string]json.RawMessage{}, "{}"},
		{map[string]json.RawMessage{"serve": json.RawMessage(`{"Peer":{},"Self":null}`)}, `{"serve":{"Self":null,"Peer":{}}}`},
		{map[string]json.RawMessage{"closed": json.RawMessage("null")}, `{"closed":null}`},
	} {
		summary, err := summarizeStatus(tt.input)
		if err != nil {
			t.Fatal(err)
		}
		got, err := json.Marshal(summary)
		if err != nil || string(got) != tt.want {
			t.Errorf("marshaled status = %s, %v; want %s", got, err, tt.want)
		}
	}
	_, err := summarizeStatus(map[string]json.RawMessage{"bad-runtime": json.RawMessage(`{"Peer":42}`)})
	if err == nil || !strings.Contains(err.Error(), "bad-runtime") {
		t.Fatalf("expected a status error naming bad-runtime, got %v", err)
	}
}
