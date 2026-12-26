// Package serve is the poll loop behind `augur serve`: it reads the
// Alertmanager v2 API on loopback, classifies the snapshot, runs the dead-man
// tracker and writes the verdict file atomically. The loop takes an injected
// clock, ticker, HTTP client and writer so tests run with no sleeps.
package serve

import (
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Interval bounds. The upper bound keeps the verdict file inside the consumer's
// 120 s stale_after.
const (
	MinInterval     = 5 * time.Second
	MaxInterval     = 60 * time.Second
	DefaultInterval = 30 * time.Second
)

// CheckInterval refuses an interval outside [MinInterval, MaxInterval].
func CheckInterval(d time.Duration) error {
	if d < MinInterval || d > MaxInterval {
		return fmt.Errorf("--interval must be between %s and %s (got %s); the upper bound keeps the verdict file inside the 120s stale_after of its reader",
			MinInterval, MaxInterval, d)
	}
	return nil
}

const alertmanagerURLFix = "use a literal loopback address, for example http://127.0.0.1:9093"

// ParseAlertmanagerURL accepts only http:// to a literal loopback address:
// 127.0.0.0/8 or [::1]. Names (localhost included), other spellings of
// 127.0.0.1 such as 127.1 or 0x7f.1, IPv4-mapped IPv6, user info and anything
// past a path are refused, because resolving or trusting them is a step the
// poller does not need. The path may carry a route prefix.
func ParseAlertmanagerURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("--alertmanager is not a valid URL; %s", alertmanagerURLFix)
	}
	if err := validateURLBase(u); err != nil {
		return nil, err
	}
	if err := validateLoopbackHost(u.Hostname()); err != nil {
		return nil, err
	}
	if err := validatePort(u.Port()); err != nil {
		return nil, err
	}
	return u, nil
}

func validateURLBase(u *url.URL) error {
	if u.Scheme != "http" {
		return fmt.Errorf("--alertmanager must use http:// (the poll stays on loopback); %s", alertmanagerURLFix)
	}
	if u.User != nil {
		return errors.New("--alertmanager must not carry user info; " + alertmanagerURLFix)
	}
	if u.RawQuery != "" || u.Fragment != "" || u.ForceQuery {
		return errors.New("--alertmanager must be a base URL without a query or fragment; " + alertmanagerURLFix)
	}
	return nil
}

var errHostNotLiteral = errors.New("--alertmanager host must be a literal loopback address, not a name; " + alertmanagerURLFix)

func validateLoopbackHost(host string) error {
	addr, err := netip.ParseAddr(host)
	if err != nil || addr.Zone() != "" {
		return errHostNotLiteral
	}
	if !isLiteralLoopback(addr) {
		return errors.New("--alertmanager must point at a loopback address (127.0.0.0/8 or [::1]); " + alertmanagerURLFix)
	}
	return nil
}

func isLiteralLoopback(addr netip.Addr) bool {
	return (addr.Is4() && addr.As4()[0] == 127) || addr == netip.IPv6Loopback()
}

func validatePort(p string) error {
	if p == "" {
		return nil
	}
	n, err := strconv.Atoi(p)
	if err != nil || n < 1 || n > 65535 {
		return errors.New("--alertmanager port is out of range; " + alertmanagerURLFix)
	}
	return nil
}

// tmpPrefix and tmpSuffix name every temp file the writer creates; startup
// cleanup removes only files that match both.
const (
	tmpPrefix = ".augur-"
	tmpSuffix = ".tmp"
)

// ErrOutDirNotWritable reports that --out's directory rejects writes.
var ErrOutDirNotWritable = errors.New("--out directory is not writable; give the service user write access to it")

// CheckOut refuses an --out whose directory is missing or not writable. It
// probes with a temp file and removes it.
func CheckOut(out string) error {
	if out == "" || strings.HasSuffix(out, string(os.PathSeparator)) {
		return errors.New("--out must name a file; for example /var/lib/augur/verdict.json")
	}
	if fi, err := os.Stat(out); err == nil && fi.IsDir() {
		return errors.New("--out is a directory; name a file inside it")
	}
	dir := filepath.Dir(out)
	fi, err := os.Stat(dir)
	if err != nil || !fi.IsDir() {
		return errors.New("--out directory does not exist; create it first and make it writable by the service user")
	}
	f, err := os.CreateTemp(dir, tmpPrefix+"probe-*"+tmpSuffix)
	if err != nil {
		return ErrOutDirNotWritable
	}
	name := f.Name()
	closeErr := f.Close()
	removeErr := os.Remove(name)
	if err := errors.Join(closeErr, removeErr); err != nil {
		return fmt.Errorf("clean up --out probe file: %w", err)
	}
	return nil
}
