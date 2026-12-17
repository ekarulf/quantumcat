package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	qconfig "github.com/ekarulf/quantumcat/internal/config"
	"tailscale.com/tailcfg"
)

func TestPublicMap(t *testing.T) {
	dir := t.TempDir()
	peer, _ := relayExport()
	if err := qconfig.WriteNew(filepath.Join(dir, "peers", "server.qpeer"), peer); err != nil {
		t.Fatal(err)
	}
	base := "hostname: relay.example.test\nstate_dir: state\nservers: [" + peer.PeerID + "]\n"
	path := writeRelayConfig(t, dir, base)
	cfg, err := loadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	probe := func() *httptest.ResponseRecorder {
		mux := http.NewServeMux()
		registerMap(mux, cfg.publicMap)
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequest("GET", "/derpmap.json", nil))
		return w
	}
	if probe().Code != 404 {
		t.Fatal("published map without opt in")
	}
	writeRelayConfig(t, dir, base+"derp_map: regions.json\n")
	file := filepath.Join(dir, "regions.json")
	for _, bad := range []string{"{}", `{"Regions":{"901":null}}`, `{"Regions":{"901":{"RegionID":901,"Nodes":[null]}}}`, `{"PrivateKey":"secret"}`} {
		if err := os.WriteFile(file, []byte(bad), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := loadConfig(path); err == nil {
			t.Fatal("accepted invalid map")
		}
	}
	if err := os.WriteFile(file, []byte(`{"Regions":{"901":{"RegionID":901,"RegionCode":"test","RegionName":"Example","Nodes":[{"Name":"901a","RegionID":901,"HostName":"relay.example.test"}]}}}`), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err = loadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	w := probe()
	var dm tailcfg.DERPMap
	if w.Code != 200 || w.Header().Get("Content-Type") != "application/json" || json.Unmarshal(w.Body.Bytes(), &dm) != nil || dm.Regions[901] == nil || bytes.Contains(w.Body.Bytes(), []byte(peer.PeerID)) {
		t.Fatal("wrong public map")
	}
}
