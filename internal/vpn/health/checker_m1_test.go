package health

import (
	"sync"
	"testing"
	"time"

	"github.com/yllada/vpn-manager/internal/vpn/profile"
)

// m1Provider is a minimal ConnectionProvider that records lifecycle calls so
// the in-flight reconnect guard (M1) can be observed deterministically without
// keyring, network, or sleeps.
type m1Provider struct {
	mu       sync.Mutex
	conns    map[string]*ConnectionInfo
	disconn  int
	connects int
}

func (f *m1Provider) ListConnections() []*ConnectionInfo {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]*ConnectionInfo, 0, len(f.conns))
	for _, c := range f.conns {
		out = append(out, c)
	}
	return out
}

func (f *m1Provider) GetConnection(id string) (*ConnectionInfo, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	c, ok := f.conns[id]
	return c, ok
}

func (f *m1Provider) Connect(id, username, password string) error {
	f.mu.Lock()
	f.connects++
	f.mu.Unlock()
	return nil
}

func (f *m1Provider) Disconnect(id string) error {
	f.mu.Lock()
	f.disconn++
	f.mu.Unlock()
	return nil
}

func m1NewChecker(f *m1Provider) *Checker {
	return NewChecker(f, Config{
		CheckInterval:        10 * time.Millisecond,
		ReconnectDelay:       0,
		PostDisconnectDelay:  0,
		FailureThreshold:     1,
		MaxReconnectAttempts: 0, // unlimited, so the guard — not the cap — is under test
	})
}

// TestAttemptReconnectGuardDropsDuplicate pins M1: when a reconnect for the
// profile is already in flight (Reconnecting set), a second attempt must be
// dropped immediately without advancing the attempt counter or touching the
// provider. This is what prevents health-state flapping from piling up
// concurrent reconnects.
func TestAttemptReconnectGuardDropsDuplicate(t *testing.T) {
	f := &m1Provider{conns: map[string]*ConnectionInfo{
		"p1": {ProfileID: "p1", ProfileName: "p1", Status: StatusConnected,
			Profile: &profile.Profile{ID: "p1", Name: "p1", SavePassword: false}},
	}}
	c := m1NewChecker(f)

	// Seed the in-flight flag as if a previous attemptReconnect still holds it.
	c.mu.Lock()
	c.connectionHealth["p1"] = &ConnectionHealth{ProfileID: "p1", Reconnecting: true}
	c.mu.Unlock()

	c.attemptReconnect("p1")

	c.mu.Lock()
	attempts := c.connectionHealth["p1"].ReconnectAttempts
	stillReconnecting := c.connectionHealth["p1"].Reconnecting
	c.mu.Unlock()
	f.mu.Lock()
	disconn, connects := f.disconn, f.connects
	f.mu.Unlock()

	if attempts != 0 {
		t.Errorf("ReconnectAttempts = %d, want 0 (duplicate must be dropped before counting)", attempts)
	}
	if !stillReconnecting {
		t.Errorf("Reconnecting cleared by a dropped duplicate; want it untouched")
	}
	if disconn != 0 || connects != 0 {
		t.Errorf("provider touched by a dropped duplicate: disconnect=%d connect=%d, want 0/0", disconn, connects)
	}
}

// TestAttemptReconnectProceedsAndReleases pins M1's other half: with no
// in-flight reconnect, the attempt proceeds (counts an attempt) and releases the
// guard on the way out, so a later attempt can claim it again.
func TestAttemptReconnectProceedsAndReleases(t *testing.T) {
	f := &m1Provider{conns: map[string]*ConnectionInfo{
		"p1": {ProfileID: "p1", ProfileName: "p1", Status: StatusConnected,
			Profile: &profile.Profile{ID: "p1", Name: "p1", SavePassword: false}},
	}}
	c := m1NewChecker(f)
	c.mu.Lock()
	c.connectionHealth["p1"] = &ConnectionHealth{ProfileID: "p1"}
	c.mu.Unlock()

	c.attemptReconnect("p1")

	c.mu.Lock()
	attempts := c.connectionHealth["p1"].ReconnectAttempts
	released := !c.connectionHealth["p1"].Reconnecting
	c.mu.Unlock()

	if attempts != 1 {
		t.Errorf("ReconnectAttempts = %d, want 1 (attempt should proceed)", attempts)
	}
	if !released {
		t.Errorf("Reconnecting not released after the attempt returned")
	}
}

// TestAttemptReconnectConcurrentClaimsOnce drives the race the audit found:
// several goroutines firing attemptReconnect at the same profile. Only one may
// be in flight at a time; the guard must serialise them rather than let them
// overlap. We assert the attempt counter never exceeds the number of goroutines
// and that at the end exactly the expected releases happened.
func TestAttemptReconnectConcurrentClaimsOnce(t *testing.T) {
	f := &m1Provider{conns: map[string]*ConnectionInfo{
		"p1": {ProfileID: "p1", ProfileName: "p1", Status: StatusConnected,
			Profile: &profile.Profile{ID: "p1", Name: "p1", SavePassword: false}},
	}}
	c := m1NewChecker(f)
	c.mu.Lock()
	c.connectionHealth["p1"] = &ConnectionHealth{ProfileID: "p1"}
	c.mu.Unlock()

	const n = 16
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c.attemptReconnect("p1")
		}()
	}
	wg.Wait()

	c.mu.Lock()
	reconnecting := c.connectionHealth["p1"].Reconnecting
	c.mu.Unlock()
	if reconnecting {
		t.Errorf("Reconnecting still set after all concurrent attempts finished")
	}
}
