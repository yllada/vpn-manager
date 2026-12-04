package network

import (
	"net"
	"testing"
	"time"
)

// startListener picks a free localhost TCP port and serves one connection,
// measuring whether a dial succeeds.
func startListener(t *testing.T) (host, port string, accept func() bool) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() {
		if err := ln.Close(); err != nil {
			t.Errorf("close listener: %v", err)
		}
	})
	_, portStr, _ := net.SplitHostPort(ln.Addr().String())
	got := make(chan struct{}, 1)
	go func() {
		conn, err := ln.Accept()
		if err == nil {
			_ = conn.Close()
			got <- struct{}{}
		}
	}()
	return "127.0.0.1", portStr, func() bool {
		select {
		case <-got:
			return true
		case <-time.After(time.Second):
			return false
		}
	}
}

// TestMeasureLatencyWithFallbackUsesExplicitPort is the regression test for
// finding #1 (S1): a WireGuard endpoint "host:51820" must be dialed on the
// address's own port, not the hardcoded 443/80/53 fallback list. Before the
// fix, an ephemeral port was never in the list, so this returned an error.
func TestMeasureLatencyWithFallbackUsesExplicitPort(t *testing.T) {
	host, port, got := startListener(t)
	addr := net.JoinHostPort(host, port)

	latency, err := MeasureLatencyWithFallback(addr, time.Second)
	if err != nil {
		t.Fatalf("MeasureLatencyWithFallback(%q) error = %v; want success on the explicit port", addr, err)
	}
	if latency < 0 {
		t.Fatalf("latency = %v; want non-negative", latency)
	}
	if !got() {
		t.Errorf("listener never accepted a connection; the probe dialled the wrong port")
	}
}

// TestMeasureLatencyWithFallbackBareHostProbesCommonPorts guards the OpenVPN
// path: a bare host (no port) must keep using the fallback list, so it fails
// against a listener that is not on 443/80/53.
func TestMeasureLatencyWithFallbackBareHostProbesCommonPorts(t *testing.T) {
	_, err := MeasureLatencyWithFallback("127.0.0.1", 200*time.Millisecond)
	if err == nil {
		t.Errorf("MeasureLatencyWithFallback(bare host) = nil; want error (nothing listens on 443/80/53 here)")
	}
}
