// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package nginx

import (
	"net"
	"strconv"
	"strings"

	"github.com/radumarias/pqcscope-infra/internal/targets"
)

// Targets suggests probe targets from the server blocks of one nginx file
// (I1 design note): each listen with ssl or quic, crossed with the block's
// server_name values. A listen without ssl or quic is not a TLS target.
// Includes are not followed and variables are not evaluated; such blocks
// are flagged instead.
func Targets(path string, src []byte) []targets.Candidate {
	type listen struct {
		host string
		port int
		line int
		def  bool
		any  bool
		tls  bool
	}
	type block struct {
		depth          int
		start          int
		names          []string
		nameLine       int
		listens        []listen
		include, sslOn bool
	}
	var (
		out   []targets.Candidate
		depth int
		cur   *block
	)
	finish := func(end int) {
		b := cur
		cur = nil
		if b == nil {
			return
		}
		names := b.names
		if len(names) == 0 {
			names = []string{""}
		}
		for _, l := range b.listens {
			if !l.tls && !b.sslOn {
				continue
			}
			for _, n := range names {
				c := targets.Candidate{Protocol: "tls", Port: l.port, Scope: []targets.Range{{Start: b.start, End: end}},
					Evidence: []targets.Evidence{{File: path, Line: l.line, Extractor: "nginx", Directive: "listen"}}}
				switch {
				case n != "" && n != "_":
					c.Host, c.SNI = n, n
					c.Evidence = append(c.Evidence, targets.Evidence{File: path, Line: b.nameLine, Extractor: "nginx", Directive: "server_name"})
				case n == "_":
					c.Host = l.host
					c.Flags = append(c.Flags, targets.FlagCatchAll)
				default:
					c.Host = l.host
				}
				if l.def && n == "" {
					c.Flags = append(c.Flags, targets.FlagCatchAll)
				}
				if l.any && c.Host == "" {
					c.Flags = append(c.Flags, targets.FlagBindAny)
				}
				if l.port == 0 {
					c.Port = 443
					c.Flags = append(c.Flags, targets.FlagDefaultPort)
				}
				if b.include {
					c.Flags = append(c.Flags, targets.FlagIncludeUnresolved)
				}
				out = append(out, c)
			}
		}
	}
	parse(src, func(s statement) {
		switch {
		case s.terminator == '{':
			depth++
			if s.name == "server" && cur == nil && len(s.args) == 0 {
				cur = &block{depth: depth, start: s.line}
			}
		case s.name == "}":
			if cur != nil && cur.depth == depth {
				finish(s.line)
			}
			if depth > 0 {
				depth--
			}
		case cur == nil || depth != cur.depth || s.terminator != ';':
		case s.name == "server_name":
			cur.names = append(cur.names, s.args...)
			cur.nameLine = s.line
		case s.name == "include":
			cur.include = true
		case s.name == "ssl" && len(s.args) == 1 && s.args[0] == "on":
			cur.sslOn = true
		case s.name == "listen" && len(s.args) > 0:
			tls := cur.sslOn
			def := false
			for _, a := range s.args[1:] {
				switch a {
				case "ssl", "quic":
					tls = true
				case "default_server", "default":
					def = true
				}
			}
			host, port, ok := splitListen(s.args[0])
			if !ok {
				return
			}
			cur.listens = append(cur.listens, listen{host: host, port: port, line: s.line, def: def, any: targets.IsAnyAddr(host), tls: tls})
		}
	})
	if cur != nil {
		finish(cur.start)
	}
	return out
}

// splitListen parses an nginx listen address: "443", "1.2.3.4:443",
// "[::1]:443", "*:443", "host:443" or "host". Unix sockets are not targets.
// A missing port is returned as 0.
func splitListen(a string) (host string, port int, ok bool) {
	if strings.HasPrefix(a, "unix:") {
		return "", 0, false
	}
	if n, err := strconv.Atoi(a); err == nil {
		return "", n, n > 0 && n < 65536
	}
	if h, p, err := net.SplitHostPort(a); err == nil {
		n, err := strconv.Atoi(p)
		if err != nil || n <= 0 || n > 65535 {
			return "", 0, false
		}
		if h == "*" {
			h = ""
		}
		return h, n, true
	}
	return strings.Trim(a, "[]"), 0, true
}
