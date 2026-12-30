package discovery

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"testing"
	"testing/synctest"
	"time"
)

func TestRetryAfterBounds(t *testing.T) {
	for value, want := range map[string]time.Duration{
		"": time.Minute, "0": time.Minute, "-1": time.Minute, "bad": time.Minute,
		"17": 17 * time.Second, "7200": time.Hour,
	} {
		res := &http.Response{Header: http.Header{"Retry-After": {value}}}
		if got := rateLimit(res).RetryAfter; got != want {
			t.Errorf("Retry-After %q yielded %v, want %v", value, got, want)
		}
	}
}

func TestRateLimitedRestart(t *testing.T) {
	for _, scenario := range []string{"matching", "tampered", "region", "keys", "nonce", "withdrawn", "head"} {
		t.Run(scenario, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				testRateLimitedRestart(t, scenario)
			})
		})
	}
}

func testRateLimitedRestart(t *testing.T, scenario string) {
	priv, old, dm := fixture(t)
	p, err := old.peer(dm)
	if err != nil {
		t.Fatal(err)
	}
	current := base64.StdEncoding.EncodeToString(old.Nonce)
	switch scenario {
	case "region":
		old.Region++
	case "keys":
		old.Node, old.Disco = old.Disco, old.Node
	case "nonce":
		rand.Read(old.Nonce)
	}
	body, err := old.sign(t.Context(), priv)
	if err != nil {
		t.Fatal(err)
	}
	switch scenario {
	case "tampered":
		var e envelope
		if err := json.Unmarshal(body, &e); err != nil {
			t.Fatal(err)
		}
		e.Signature[0] ^= 1
		body, err = json.Marshal(e)
		if err != nil {
			t.Fatal(err)
		}
	case "withdrawn":
		body = nil
	}

	// A 429 can confirm a live pairing but never transfers ownership. Stop
	// during the second cooldown and ensure neither attempt withdrew it.
	const wait = 30 * time.Minute
	start := time.Now()
	heads, reports := 0, 0
	c := clientFor(func(w http.ResponseWriter, req *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch req.Method {
		case "GET":
			if req.URL.String() == mapURL(DefaultOrigin, "qcat") {
				json.NewEncoder(w).Encode(dm)
			} else {
				w.WriteHeader(404)
			}
			return
		case "HEAD":
			if heads >= 2 || time.Since(start) != time.Duration(heads)*wait {
				t.Fatalf("unexpected challenge at %v", time.Since(start))
			}
			heads++
			if scenario != "head" {
				nonce := make([]byte, 32)
				rand.Read(nonce)
				w.Header().Set("Qcat-Current", current)
				w.Header().Set("Qcat-Nonce", base64.StdEncoding.EncodeToString(nonce))
				w.Header().Set("Qcat-Issued", strconv.FormatInt(time.Now().UnixMilli(), 10))
				w.WriteHeader(204)
				return
			}
		case "PUT":
			if scenario == "head" {
				t.Fatal("published without a challenge")
			}
		default:
			t.Fatalf("unexpected %s for another publisher's record", req.Method)
		}
		w.Header().Set("Retry-After", "1800")
		w.WriteHeader(429)
		w.Write(body)
	})
	ctx, cancel := context.WithTimeout(t.Context(), wait+time.Second)
	defer cancel()
	err = c.run(ctx, DefaultOrigin, priv, p, func(err error) {
		reports++
		if scenario == "matching" {
			if err != nil {
				t.Fatal("matching signed pairing should display its QR", err)
			}
		} else {
			var limit *RateLimitError
			if !errors.As(err, &limit) || limit.RetryAfter != wait {
				t.Fatal("expected a cooldown without displaying a QR", err)
			}
		}
	})
	if err != nil || heads != 2 || reports != 2 {
		t.Fatalf("challenges %d, reports %d, error %v", heads, reports, err)
	}
}
