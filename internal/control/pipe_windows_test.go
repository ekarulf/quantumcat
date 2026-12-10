package control

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"testing"
)

func TestWindowsRuntimeScope(t *testing.T) {
	dir := t.TempDir()
	other := t.TempDir()
	for _, cfg := range []string{dir, other} {
		close, err := Start(t.Context(), cfg, "serve", func() any { return cfg }, func() {})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(close)
	}
	duplicate, err := Start(t.Context(), dir, "serve", func() any { return nil }, func() {})
	if err == nil {
		duplicate()
		t.Fatal("second listener claimed an active runtime name")
	}
	for _, cfg := range []string{dir, other} {
		response, err := Query(cfg, "", "status")
		var got string
		if err != nil || len(response) != 1 || json.Unmarshal(response["serve"], &got) != nil || got != cfg {
			t.Fatalf("Query(%s) = %s, %v", cfg, response, err)
		}
	}
}

// Abrupt process exit must release the pipe and its discovery marker.
func TestWindowsAbandonedRuntime(t *testing.T) {
	const helperDir = "QCAT_TEST_CONTROL_CHILD_DIR"
	if dir, ok := os.LookupEnv(helperDir); ok {
		_, err := Start(context.Background(), dir, "serve", func() any { return "running" }, func() {})
		if err != nil {
			t.Fatal(err)
		}
		fmt.Println("ready")
		select {}
	}
	dir := t.TempDir()
	helper := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestWindowsAbandonedRuntime$")
	helper.Env = append(os.Environ(), helperDir+"="+dir)
	helper.Stderr = os.Stderr
	out, err := helper.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := helper.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if helper.ProcessState == nil {
			helper.Process.Kill()
			helper.Wait()
		}
	})
	line, err := bufio.NewReader(out).ReadString('\n')
	if err != nil || line != "ready\n" {
		t.Fatalf("helper startup: %q, %v", line, err)
	}
	if err := helper.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	_ = helper.Wait()
	response, err := Query(dir, "", "status")
	if err != nil || len(response) != 0 {
		t.Fatalf("abandoned status: %v, %v", response, err)
	}
	close, err := Start(t.Context(), dir, "serve", func() any { return "restarted" }, func() {})
	if err != nil {
		t.Fatalf("reclaiming runtime: %v", err)
	}
	defer close()
	response, err = Query(dir, "serve", "status")
	var got string
	if err != nil || len(response) != 1 || json.Unmarshal(response["serve"], &got) != nil || got != "restarted" {
		t.Fatalf("restarted status: %v, %v", response, err)
	}
}
