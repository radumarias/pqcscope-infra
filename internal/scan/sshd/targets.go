// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package sshd

import (
	"net"
	"path"
	"strconv"
	"strings"

	"github.com/radumarias/pqcscope-infra/internal/targets"
)

// Targets suggests SSH probe targets from an sshd_config (I1 design note):
// global ListenAddress and Port lines. Lines inside a Match block are
// ignored (they must not leak into the global scope), and ssh_config
// (client) files yield nothing.
func Targets(file string, src []byte) []targets.Candidate {
	base := strings.ToLower(path.Base(file))
	if strings.HasPrefix(base, "ssh_config") || path.Base(path.Dir(strings.ToLower(file))) == "ssh_config.d" {
		return nil
	}
	type addr struct {
		host string
		port int
		line int
	}
	var (
		addrs     []addr
		ports     []int
		portLine  int
		globalEnd = 0
		lineNo    = 0
		inMatch   bool
	)
	for _, raw := range strings.Split(string(src), "\n") {
		lineNo++
		line := strings.TrimSpace(strings.TrimRight(raw, "\r"))
		if line == "" || line[0] == '#' {
			continue
		}
		kw, rest, _ := splitKeyword(raw, line)
		switch {
		case strings.EqualFold(kw, "Match"):
			inMatch = true
		case inMatch:
		case strings.EqualFold(kw, "Port"):
			if n, err := strconv.Atoi(firstArg(rest)); err == nil && n > 0 && n < 65536 {
				ports = append(ports, n)
				portLine = lineNo
			}
		case strings.EqualFold(kw, "ListenAddress"):
			a := firstArg(rest)
			if a == "" {
				continue
			}
			if h, p, err := net.SplitHostPort(a); err == nil {
				if n, err := strconv.Atoi(p); err == nil && n > 0 && n < 65536 {
					addrs = append(addrs, addr{host: h, port: n, line: lineNo})
				}
				continue
			}
			addrs = append(addrs, addr{host: strings.Trim(a, "[]"), line: lineNo})
		}
		if !inMatch {
			globalEnd = lineNo
		}
	}
	defaultPort := false
	if len(ports) == 0 {
		ports, defaultPort = []int{22}, true
	}
	scope := []targets.Range{{Start: 1, End: globalEnd}}
	mk := func(host string, port, line int, directive string, assumed bool) targets.Candidate {
		c := targets.Candidate{Protocol: "ssh", Host: host, Port: port, Scope: scope,
			Evidence: []targets.Evidence{{File: file, Line: line, Extractor: "sshd", Directive: directive}}}
		if targets.IsAnyAddr(host) {
			c.Host = ""
			c.Flags = append(c.Flags, targets.FlagBindAny)
		}
		if assumed {
			c.Flags = append(c.Flags, targets.FlagDefaultPort)
		}
		return c
	}
	var out []targets.Candidate
	if len(addrs) == 0 {
		// Only an explicit Port makes an sshd_config a candidate without a
		// ListenAddress; the bare default (any address, port 22) says nothing.
		if defaultPort {
			return nil
		}
		for _, p := range ports {
			out = append(out, mk("", p, portLine, "Port", false))
		}
		return out
	}
	for _, a := range addrs {
		if a.port != 0 {
			out = append(out, mk(a.host, a.port, a.line, "ListenAddress", false))
			continue
		}
		for _, p := range ports {
			out = append(out, mk(a.host, p, a.line, "ListenAddress", defaultPort))
		}
	}
	return out
}
