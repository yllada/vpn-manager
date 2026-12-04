package atomicfile

import (
	"bytes"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

// TestWriteCreatesFileWithContentAndPerm pins the core contract: Write must
// produce a file at the destination containing exactly the given bytes and
// carrying the requested permission.
func TestWriteCreatesFileWithContentAndPerm(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "secret.conf")
	data := []byte("server vpn.example.com\nca /etc/ssl/ca.pem\n")

	if err := Write(target, data, 0600); err != nil {
		t.Fatalf("Write: %v", err)
	}

	got, err := os.ReadFile(target)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	if !bytes.Equal(got, data) {
		t.Errorf("content = %q, want %q", got, data)
	}
	info, err := os.Stat(target)
	if err != nil {
		t.Fatalf("Stat: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0600 {
		t.Errorf("perm = %o, want 0600", perm)
	}
}

// TestWriteOverwritesExisting pins that Write is a replacement, not an
// append: a prior file at the destination is fully replaced by the new content.
func TestWriteOverwritesExisting(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "f")

	if err := Write(target, []byte("old-value"), 0600); err != nil {
		t.Fatalf("first Write: %v", err)
	}
	if err := Write(target, []byte("new-shorter"), 0640); err != nil {
		t.Fatalf("second Write: %v", err)
	}

	got, _ := os.ReadFile(target)
	if string(got) != "new-shorter" {
		t.Errorf("content = %q, want %q (old content must not leak)", got, "new-shorter")
	}
	info, _ := os.Stat(target)
	if perm := info.Mode().Perm(); perm != 0640 {
		t.Errorf("perm = %o, want 0640 (overwrite must re-apply perm)", perm)
	}
}

// TestWriteLeavesNoTempFiles pins the crash-safety invariant at the happy path:
// after a successful Write the directory holds only the destination, no stray
// .tmp-* temp file.
func TestWriteLeavesNoTempFiles(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target")

	if err := Write(target, []byte("x"), 0600); err != nil {
		t.Fatalf("Write: %v", err)
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	if len(names) != 1 || names[0] != "target" {
		t.Errorf("dir entries = %v, want exactly [target] (no leftover temp)", names)
	}
}

// TestWriteConcurrentIsTornReadFree pins the reason atomicfile exists: when
// many goroutines race to write different-length payloads to one path, any
// reader must always see one complete payload (an old one or a new one), never
// a truncated mix. A naive non-atomic Write(path) would interleave and
// occasionally be observed half-written.
func TestWriteConcurrentIsTornReadFree(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "shared")

	payA := []byte("A")
	payB := bytes.Repeat([]byte("B"), 4096)

	const writers = 8
	var wg sync.WaitGroup
	// Writers alternate the two payloads (different sizes) to maximise the
	// chance of a torn read under a non-atomic implementation.
	for i := 0; i < writers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			payload := payA
			if i%2 == 0 {
				payload = payB
			}
			if err := Write(target, payload, 0600); err != nil {
				t.Errorf("concurrent Write: %v", err)
				return
			}
		}(i)
	}
	wg.Wait()

	// Final file must be exactly one of the two payloads, fully.
	final, err := os.ReadFile(target)
	if err != nil {
		t.Fatalf("final ReadFile: %v", err)
	}
	if !bytes.Equal(final, payA) && !bytes.Equal(final, payB) {
		t.Errorf("final file is neither payload A nor B (torn write): len=%d", len(final))
	}
}

// TestWriteToNonExistentDirFails pins that Write does not silently create
// parent directories: writing into a missing dir must return an error, so a
// misconfigured path is loud instead of fabricating structure.
func TestWriteToNonExistentDirFails(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "no", "such", "dir", "f")

	err := Write(target, []byte("x"), 0600)
	if err == nil {
		t.Fatal("Write to a non-existent directory must fail")
	}
	if _, statErr := os.Stat(target); !os.IsNotExist(statErr) {
		t.Errorf("destination unexpectedly exists after failed Write")
	}
}
