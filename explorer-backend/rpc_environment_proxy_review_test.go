package main

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"sync/atomic"
	"testing"
)

func TestScopedRPCDoesNotInheritProxy(t *testing.T) {
	// ProxyFromEnvironment caches its configuration once per process.
	// Isolate the actual transport test from all other HTTP tests.
	if os.Getenv("ZARAX_RPC_PROXY_TEST_CHILD") != "1" {
		cmd := exec.Command(os.Args[0], "-test.run=^TestScopedRPCDoesNotInheritProxy$", "-test.v")
		cmd.Env = append(os.Environ(), "ZARAX_RPC_PROXY_TEST_CHILD=1")
		output, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("isolated fixture failed: %v\n%s", err, output)
		}
		return
	}
	const key = "disposable-fixture-rpc-key"
	var originCalls, proxyCalls, scopedAtProxy atomic.Int32
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		originCalls.Add(1)
		if req.Header.Get("x-api-key") != key {
			t.Error("configured origin missing fixture token")
		}
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":"23"}`))
	}))
	defer origin.Close()
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		proxyCalls.Add(1)
		if req.Header.Get("x-api-key") == key {
			scopedAtProxy.Add(1)
		}
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":"99"}`))
	}))
	defer proxy.Close()
	for _, name := range []string{"HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"} {
		t.Setenv(name, proxy.URL)
	}
	t.Setenv("NO_PROXY", "")
	t.Setenv("no_proxy", "")
	t.Setenv("REQUEST_METHOD", "")
	t.Setenv("RPC_API_KEY", key)
	// Use a reserved hostname so Go doesn't apply its loopback proxy bypass.
	// The test-only dialer maps that name to a loopback origin, refuses every
	// other destination except the disposable loopback proxy; no DNS/network.
	const remote = "http://fixture.invalid"
	original := http.DefaultTransport
	tr := original.(*http.Transport).Clone()
	defer tr.CloseIdleConnections()
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		switch addr {
		case "fixture.invalid:80":
			addr = strings.TrimPrefix(origin.URL, "http://")
		case strings.TrimPrefix(proxy.URL, "http://"):
		default:
			return nil, fmt.Errorf("unexpected fixture dial")
		}
		var dialer net.Dialer
		return dialer.DialContext(ctx, network, addr)
	}
	http.DefaultTransport = tr
	defer func() { http.DefaultTransport = original }()
	accepted := func() bool {
		c := newRPCClient(remote, key)
		raw, err := c.callCtx(context.Background(), "fixture_get", []any{})
		return err == nil && string(raw) == `"23"`
	}()
	if !accepted || originCalls.Load() != 1 || proxyCalls.Load() != 0 || scopedAtProxy.Load() != 0 {
		t.Errorf("configured result accepted=%v origin=%d proxy=%d scoped_at_proxy=%d", accepted, originCalls.Load(), proxyCalls.Load(), scopedAtProxy.Load())
	}
}
