// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package targets

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// Target is one endpoint the probe may contact.
type Target struct {
	Protocol  string `yaml:"protocol"` // tls or ssh
	Host      string `yaml:"host"`
	Port      int    `yaml:"port"`
	SNI       string `yaml:"sni,omitempty"`
	Confirmed bool   `yaml:"confirmed"`
	Note      string `yaml:"note,omitempty"`
}

// String renders the target as protocol://host:port.
func (t Target) String() string {
	return t.Protocol + "://" + net.JoinHostPort(t.Host, strconv.Itoa(t.Port))
}

// DefaultTargetsFile is where confirmed targets are kept, reviewed in a PR.
const DefaultTargetsFile = ".pqcscope/probe-targets.yaml"

// MaxTargets bounds one probe run.
const MaxTargets = 256

type confirmedFile struct {
	Targets []Target `yaml:"targets"`
}

// LoadConfirmed parses a targets file and returns only the entries with
// confirmed: true. Every entry, confirmed or not, must be a single host: an
// entry with a wildcard, CIDR block or address range rejects the whole file.
func LoadConfirmed(data []byte) (confirmed []Target, unconfirmed int, err error) {
	var f confirmedFile
	dec := yaml.NewDecoder(strings.NewReader(string(data)))
	dec.KnownFields(true)
	if err := dec.Decode(&f); err != nil {
		return nil, 0, fmt.Errorf("targets file: %w", err)
	}
	for i, t := range f.Targets {
		t.Protocol = strings.ToLower(strings.TrimSpace(t.Protocol))
		t.Host = strings.TrimSpace(t.Host)
		if t.Port == 0 {
			t.Port = DefaultPort(t.Protocol)
		}
		if err := Validate(t); err != nil {
			return nil, 0, fmt.Errorf("targets file entry %d: %w", i+1, err)
		}
		if !t.Confirmed {
			unconfirmed++
			continue
		}
		confirmed = append(confirmed, t)
	}
	if len(confirmed) > MaxTargets {
		return nil, 0, fmt.Errorf("targets file: %d confirmed targets, at most %d per run", len(confirmed), MaxTargets)
	}
	return confirmed, unconfirmed, nil
}

// ParseTarget parses an explicit --target value: tls://host:port or
// ssh://host:port, with an optional ?sni=name for TLS. A target given on the
// command line is explicit and counts as confirmed.
func ParseTarget(s string) (Target, error) {
	u, err := url.Parse(strings.TrimSpace(s))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return Target{}, fmt.Errorf("target %q: want tls://host:port or ssh://host:port", s)
	}
	if u.User != nil || (u.Path != "" && u.Path != "/") || u.Fragment != "" {
		return Target{}, fmt.Errorf("target %q: only scheme, host, port and ?sni= are allowed", s)
	}
	t := Target{Protocol: strings.ToLower(u.Scheme), Host: u.Hostname(), Confirmed: true}
	if p := u.Port(); p != "" {
		n, err := strconv.Atoi(p)
		if err != nil {
			return Target{}, fmt.Errorf("target %q: bad port", s)
		}
		t.Port = n
	} else {
		t.Port = DefaultPort(t.Protocol)
	}
	for k, v := range u.Query() {
		if k != "sni" || len(v) != 1 || t.Protocol != "tls" {
			return Target{}, fmt.Errorf("target %q: only ?sni= is allowed, for tls", s)
		}
		t.SNI = v[0]
	}
	if err := Validate(t); err != nil {
		return Target{}, fmt.Errorf("target %q: %w", s, err)
	}
	return t, nil
}

// DefaultPort is 443 for tls and 22 for ssh.
func DefaultPort(protocol string) int {
	switch protocol {
	case "tls":
		return 443
	case "ssh":
		return 22
	}
	return 0
}

// Validate rejects anything that is not one protocol, one host and one port.
func Validate(t Target) error {
	if t.Protocol != "tls" && t.Protocol != "ssh" {
		return fmt.Errorf("protocol %q: want tls or ssh", t.Protocol)
	}
	if t.Port < 1 || t.Port > 65535 {
		return fmt.Errorf("port %d out of range", t.Port)
	}
	if err := ValidateHost(t.Host); err != nil {
		return err
	}
	if t.SNI != "" {
		if t.Protocol != "tls" {
			return errors.New("sni is only valid for tls")
		}
		if err := ValidateHost(t.SNI); err != nil {
			return fmt.Errorf("sni: %w", err)
		}
	}
	return nil
}

// ValidateHost accepts one DNS name or one IP address. Wildcards, CIDR
// blocks, ranges, lists and unspecified addresses are rejected.
func ValidateHost(h string) error {
	switch {
	case h == "":
		return errors.New("host is required")
	case strings.ContainsAny(h, "*?"):
		return fmt.Errorf("host %q: wildcards are not allowed", h)
	case strings.Contains(h, "/"):
		return fmt.Errorf("host %q: CIDR blocks are not allowed", h)
	case strings.ContainsAny(h, ", \t[]{}$%"):
		return fmt.Errorf("host %q: one host per entry, no lists or templates", h)
	}
	if ip := net.ParseIP(h); ip != nil {
		if ip.IsUnspecified() || ip.IsMulticast() {
			return fmt.Errorf("host %q: not a single endpoint", h)
		}
		return nil
	}
	if i := strings.IndexByte(h, '-'); i >= 0 && net.ParseIP(h[:i]) != nil {
		return fmt.Errorf("host %q: address ranges are not allowed", h)
	}
	if len(h) > 253 {
		return fmt.Errorf("host %q: too long", h)
	}
	for _, label := range strings.Split(strings.TrimSuffix(h, "."), ".") {
		if label == "" || len(label) > 63 {
			return fmt.Errorf("host %q: not a valid DNS name", h)
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
				return fmt.Errorf("host %q: not a valid DNS name", h)
			}
		}
	}
	return nil
}
