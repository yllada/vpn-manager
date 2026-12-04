package stats

import (
	"testing"
	"time"
)

// TestFormatParseTimestampRoundTrip pins the timestamp contract: a time
// formatted for SQLite must parse back to the same wall-clock value. The
// format is the plain "2006-01-02 15:04:05" form (no monotonic suffix, no
// offset) so SQLite date() functions can operate on the stored column.
func TestFormatParseTimestampRoundTrip(t *testing.T) {
	fixed := time.Date(2025, 12, 15, 10, 30, 45, 0, time.Local)
	got := parseTimestamp(formatTimestamp(fixed))
	if !got.Equal(fixed) {
		t.Errorf("round-trip = %v, want %v", got, fixed)
	}
}

// TestParseTimestampAcceptsDriverFormats pins that parseTimestamp understands
// every format the modernc.org/sqlite driver can hand back (ISO 8601 with and
// without Z, RFC 3339, plus the SQLite form we write). Without this, reads of
// rows written by a different driver version would silently become zero times.
func TestParseTimestampAcceptsDriverFormats(t *testing.T) {
	base := time.Date(2025, 12, 15, 10, 30, 45, 0, time.Local)
	cases := []struct {
		format string
	}{
		{sqliteTimestampFormat},
		{"2006-01-02T15:04:05Z"},
		{"2006-01-02T15:04:05"},
		{time.RFC3339},
	}
	for _, c := range cases {
		// Note: "2006-01-02T15:04:05Z" has a literal Z, so ParseInLocation
		// returns Local (not UTC); every format parses back to the base Local
		// wall value, so we compare against base uniformly.
		if got := parseTimestamp(base.Format(c.format)); !got.Equal(base) {
			t.Errorf("format %q: parsed %v, want %v", c.format, got, base)
		}
	}
}

// TestParseTimestampZeroOnUnparseable pins the fail-soft behavior: an empty or
// unrecognized string yields the zero time (never a panic), which callers treat
// as "absent".
func TestParseTimestampZeroOnUnparseable(t *testing.T) {
	if got := parseTimestamp(""); !got.IsZero() {
		t.Errorf("empty string parsed to %v, want zero", got)
	}
	if got := parseTimestamp("not a timestamp"); !got.IsZero() {
		t.Errorf("garbage parsed to %v, want zero", got)
	}
}

// TestFormatTimestampTruncatesToSecond pins that formatTimestamp drops the
// sub-second components (and any monotonic suffix) — the stored column is a
// whole-second "2006-01-02 15:04:05" value. SQLite date() and cross-restart
// comparisons only work if the fractional part is gone.
func TestFormatTimestampTruncatesToSecond(t *testing.T) {
	now := time.Now().Add(123456789) // fractional nanoseconds
	truncated := now.Truncate(time.Second)
	if got := formatTimestamp(now); got != truncated.Format(sqliteTimestampFormat) {
		t.Errorf("formatTimestamp = %q, want %q (sub-second + monotonic must be dropped)", got, truncated.Format(sqliteTimestampFormat))
	}
}
