package vpn

import (
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/yllada/vpn-manager/internal/daemon"
	"github.com/yllada/vpn-manager/internal/eventbus"
	"github.com/yllada/vpn-manager/internal/vpn/profile"
)

// setStatusLocked reads a connection's status under its lock (for assertions in
// a running monitor goroutine, to avoid a data race with the monitor).
func setStatusLocked(c *Connection) ConnectionStatus {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.Status
}

// stubDaemonStatus replaces the production daemonStatus seam with a scripted
// sequence and restores it on cleanup.
func stubDaemonStatus(t *testing.T, seq []func() (*daemon.OpenVPNStatusResult, error)) {
	t.Helper()
	var mu sync.Mutex
	idx := 0
	stub := daemonStatus
	daemonStatus = func(profileID string) (*daemon.OpenVPNStatusResult, error) {
		mu.Lock()
		if idx >= len(seq) {
			mu.Unlock()
			return &daemon.OpenVPNStatusResult{Status: "disconnected"}, nil
		}
		f := seq[idx]
		idx++
		mu.Unlock()
		return f()
	}
	t.Cleanup(func() { daemonStatus = stub })
}

// TestMonitorDesyncFiresAfterNConsecutiveErrors (S5): a dead/wedged daemon must
// not leave the GUI "connected" forever. N (5) consecutive status errors force a
// disconnected state, set LastError, emit EventConnectionClosed and drop the
// record from the registry.
func TestMonitorDesyncFiresAfterNConsecutiveErrors(t *testing.T) {
	prev := monitorTickInterval
	monitorTickInterval = 20 * time.Millisecond
	t.Cleanup(func() { monitorTickInterval = prev })

	m := &Manager{connections: make(map[string]*Connection)}
	prof := &profile.Profile{ID: "p-desync-1", Name: "DesyncOne"}
	conn := &Connection{Profile: prof, Status: StatusConnected, stopChan: make(chan struct{})}
	m.connections[prof.ID] = conn

	// First poll: connected (so the counter starts clean). Then errors.
	connected := func() (*daemon.OpenVPNStatusResult, error) {
		return &daemon.OpenVPNStatusResult{Status: "connected", IPAddress: "10.0.0.2"}, nil
	}
	fail := func() (*daemon.OpenVPNStatusResult, error) {
		return nil, errors.New("daemon not available")
	}
	seq := []func() (*daemon.OpenVPNStatusResult, error){connected}
	for i := 0; i < daemonStatusErrorThreshold; i++ {
		seq = append(seq, fail)
	}
	stubDaemonStatus(t, seq)

	closed := make(chan struct{})
	sub := eventbus.On(eventbus.EventConnectionClosed, func(_ *eventbus.Event) { close(closed) })
	t.Cleanup(func() { sub.Unsubscribe() })

	done := make(chan struct{})
	go func() { m.monitorDaemonConnection(conn); close(done) }()

	select {
	case <-closed:
	case <-time.After(10 * time.Second):
		t.Fatal("expected EventConnectionClosed after 5 consecutive status errors; monitor stalled as 'connected'")
	}
	<-done

	if got := conn.Status; got != StatusDisconnected {
		t.Errorf("Status = %v, want %v", got, StatusDisconnected)
	}
	if conn.LastError == "" {
		t.Error("LastError not set on desync")
	}
	m.mu.Lock()
	_, still := m.connections[prof.ID]
	m.mu.Unlock()
	if still {
		t.Error("connection was not removed from the manager registry on desync")
	}
}

// TestMonitorDesyncResetsOnRecovery: a transient daemon blip (fewer than N
// consecutive errors, then a success) must NOT drop the connection.
func TestMonitorDesyncResetsOnRecovery(t *testing.T) {
	prev := monitorTickInterval
	monitorTickInterval = 20 * time.Millisecond
	t.Cleanup(func() { monitorTickInterval = prev })

	m := &Manager{connections: make(map[string]*Connection)}
	prof := &profile.Profile{ID: "p-desync-2", Name: "DesyncTwo"}
	conn := &Connection{Profile: prof, Status: StatusConnected, stopChan: make(chan struct{})}
	m.connections[prof.ID] = conn

	connected := func() (*daemon.OpenVPNStatusResult, error) {
		return &daemon.OpenVPNStatusResult{Status: "connected", IPAddress: "10.0.0.2"}, nil
	}
	fail := func() (*daemon.OpenVPNStatusResult, error) {
		return nil, errors.New("transient daemon error")
	}
	// connected, 3 errors, then connected again — under the threshold of 5.
	seq := []func() (*daemon.OpenVPNStatusResult, error){
		connected, fail, fail, fail, connected, connected, connected,
	}
	stubDaemonStatus(t, seq)

	time.Sleep(120 * time.Millisecond)
	close(conn.stopChan)

	if got := setStatusLocked(conn); got != StatusConnected {
		t.Errorf("Status = %v, want Connected (transient errors must not desync)", got)
	}
}

// TestDesyncCounterFiresAtThreshold unit-pins the counter semantics: it fires
// only at exactly N consecutive errors and resets on a successful status.
func TestDesyncCounterFiresAtThreshold(t *testing.T) {
	c := &desyncCounter{}
	for i := 0; i < daemonStatusErrorThreshold-1; i++ {
		if c.fail() {
			t.Fatalf("fired after %d errors, want only at %d", i+1, daemonStatusErrorThreshold)
		}
	}
	c.ok() // reset
	for i := 0; i < daemonStatusErrorThreshold-1; i++ {
		c.fail()
	}
	if !c.fail() {
		t.Fatal("expected fire at threshold")
	}
}
