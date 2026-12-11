// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

// Package targets holds probe-target candidates (extracted from configs by
// scan --emit-targets) and the confirmed targets file the live probe reads
// (roadmap item I1).
//
// Candidates are not findings: they have no severity and never feed
// --fail-on. Nothing in this package opens a network connection.
package targets

import (
	"fmt"
	"net"
	"path"
	"slices"
	"sort"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/radumarias/pqcscope-infra/internal/result"
)

// Candidate is a suggested probe target. It is not a result.Result.
type Candidate struct {
	Host       string     `json:"host" yaml:"host"`
	Port       int        `json:"port" yaml:"port"`
	Protocol   string     `json:"protocol" yaml:"protocol"` // tls or ssh
	SNI        string     `json:"sni" yaml:"sni"`
	Evidence   []Evidence `json:"evidence" yaml:"evidence"`
	Confidence string     `json:"confidence" yaml:"confidence"` // high, medium or low
	Flags      []string   `json:"flags" yaml:"flags"`
	DedupeKey  string     `json:"dedupeKey" yaml:"dedupeKey"`
	FindingIDs []string   `json:"findingIds" yaml:"findingIds"`

	// Scope is the line ranges of the block the candidate came from, used
	// to link findings in the same block. Not serialised.
	Scope []Range `json:"-" yaml:"-"`
}

// Evidence points at the directive a candidate came from.
type Evidence struct {
	File      string `json:"file" yaml:"file"`
	Line      int    `json:"line" yaml:"line"`
	Extractor string `json:"extractor" yaml:"extractor"`
	Directive string `json:"directive" yaml:"directive"`
}

// Range is an inclusive 1-based line range.
type Range struct{ Start, End int }

// Flags.
const (
	FlagTemplated          = "templated"
	FlagWildcard           = "wildcard"
	FlagCatchAll           = "catch-all"
	FlagPrivateIP          = "private-ip"
	FlagDefaultPort        = "default-port-assumed"
	FlagUnresolvedVariable = "unresolved-variable"
	FlagIncludeUnresolved  = "include-unresolved"
	FlagBindAny            = "bind-any"
	FlagLocalhost          = "localhost"
	FlagTestPath           = "test-path"
)

// lowFlags make a candidate low confidence: it should not be confirmed
// without a person deciding what the real host is.
var lowFlags = map[string]bool{
	FlagTemplated: true, FlagWildcard: true, FlagCatchAll: true, FlagPrivateIP: true,
	FlagUnresolvedVariable: true, FlagLocalhost: true, FlagTestPath: true,
}

// Finalize classifies, deduplicates, links and sorts candidates. results
// are the findings of the same scan; a finding in a candidate's block is
// linked as RuleID@File:Line.
func Finalize(cands []Candidate, results []result.Result) []Candidate {
	byKey := map[string]*Candidate{}
	var order []string
	for _, c := range cands {
		c.Host = strings.TrimSuffix(strings.ToLower(c.Host), ".")
		c.SNI = strings.TrimSuffix(strings.ToLower(c.SNI), ".")
		for _, ev := range c.Evidence {
			if IsTestPath(ev.File) {
				c.Flags = append(c.Flags, FlagTestPath)
			}
		}
		c.Flags = append(c.Flags, hostFlags(c.Host)...)
		if c.SNI != "" && c.SNI != c.Host {
			c.Flags = append(c.Flags, hostFlags(c.SNI)...)
		}
		for _, r := range results {
			for _, ev := range c.Evidence {
				if r.File != ev.File {
					continue
				}
				for _, s := range c.Scope {
					if r.Line >= s.Start && r.Line <= s.End {
						c.FindingIDs = append(c.FindingIDs, fmt.Sprintf("%s@%s:%d", r.RuleID, r.File, r.Line))
					}
				}
			}
		}
		c.DedupeKey = strings.Join([]string{c.Protocol, c.Host, strconv.Itoa(c.Port), c.SNI}, "|")
		if prev, ok := byKey[c.DedupeKey]; ok {
			prev.Evidence = append(prev.Evidence, c.Evidence...)
			prev.Flags = append(prev.Flags, c.Flags...)
			prev.FindingIDs = append(prev.FindingIDs, c.FindingIDs...)
			continue
		}
		cc := c
		byKey[c.DedupeKey] = &cc
		order = append(order, c.DedupeKey)
	}
	out := make([]Candidate, 0, len(order))
	for _, k := range order {
		c := *byKey[k]
		c.Scope = nil
		c.Flags = uniq(c.Flags)
		c.FindingIDs = uniq(c.FindingIDs)
		c.Confidence = confidence(c)
		if c.Flags == nil {
			c.Flags = []string{}
		}
		if c.FindingIDs == nil {
			c.FindingIDs = []string{}
		}
		out = append(out, c)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if ri, rj := rank(out[i].Confidence), rank(out[j].Confidence); ri != rj {
			return ri < rj
		}
		return out[i].DedupeKey < out[j].DedupeKey
	})
	return out
}

func rank(c string) int {
	switch c {
	case "high":
		return 0
	case "medium":
		return 1
	}
	return 2
}

func confidence(c Candidate) string {
	if c.Host == "" {
		return "low"
	}
	for _, f := range c.Flags {
		if lowFlags[f] {
			return "low"
		}
	}
	if net.ParseIP(c.Host) != nil || slices.Contains(c.Flags, FlagDefaultPort) || slices.Contains(c.Flags, FlagIncludeUnresolved) || !strings.Contains(c.Host, ".") {
		return "medium"
	}
	return "high"
}

func uniq(s []string) []string {
	if len(s) == 0 {
		return nil
	}
	s = slices.Clone(s)
	sort.Strings(s)
	return slices.Compact(s)
}

// hostFlags classifies a host or SNI value.
func hostFlags(h string) []string {
	var f []string
	switch {
	case h == "":
		return nil
	case strings.ContainsAny(h, "{}") || strings.Contains(h, "%("):
		f = append(f, FlagTemplated)
	case strings.Contains(h, "$"):
		f = append(f, FlagUnresolvedVariable)
	}
	if strings.ContainsAny(h, "*~") || strings.HasPrefix(h, ".") {
		f = append(f, FlagWildcard)
	}
	if h == "_" || h == "default" || h == "default_server" {
		f = append(f, FlagCatchAll)
	}
	if h == "localhost" || strings.HasSuffix(h, ".localhost") {
		f = append(f, FlagLocalhost)
	}
	if ip := net.ParseIP(h); ip != nil {
		switch {
		case ip.IsLoopback():
			f = append(f, FlagLocalhost)
		case ip.IsUnspecified():
			f = append(f, FlagBindAny)
		case ip.IsPrivate() || ip.IsLinkLocalUnicast():
			f = append(f, FlagPrivateIP)
		}
	}
	return f
}

// IsAnyAddr reports whether a bind address means every interface.
func IsAnyAddr(a string) bool {
	switch a {
	case "", "*", "0.0.0.0", "::", "[::]":
		return true
	}
	return false
}

// IsTestPath reports whether a relative path looks like a test or example
// fixture.
func IsTestPath(rel string) bool {
	for _, seg := range strings.Split(path.Dir(strings.ToLower(rel)), "/") {
		switch seg {
		case "test", "tests", "testdata", "fixtures", "example", "examples", "spec":
			return true
		}
	}
	return false
}

// Counts returns the number of candidates per confidence.
func Counts(cs []Candidate) (high, medium, low int) {
	for _, c := range cs {
		switch c.Confidence {
		case "high":
			high++
		case "medium":
			medium++
		default:
			low++
		}
	}
	return
}

// File is the document written by --emit-targets.
type File struct {
	Note       string      `yaml:"note"`
	Candidates []Candidate `yaml:"candidates"`
}

// MarshalCandidates renders the candidates file.
func MarshalCandidates(cs []Candidate) ([]byte, error) {
	if cs == nil {
		cs = []Candidate{}
	}
	return yaml.Marshal(File{
		Note: "Probe-target candidates suggested by pqcscope-infra scan. Nothing here is probed. Review them, copy the ones you own into " +
			".pqcscope/probe-targets.yaml with confirmed: true, and get that file reviewed in a pull request.",
		Candidates: cs,
	})
}

// Summary is the text-report section for candidates. It is empty when there
// are none.
func Summary(cs []Candidate, emitted string) []byte {
	if len(cs) == 0 {
		return nil
	}
	h, m, l := Counts(cs)
	var b strings.Builder
	fmt.Fprintf(&b, "\nProbe-target candidates: %d (high %d, medium %d, low %d). Not findings; nothing was contacted.\n", len(cs), h, m, l)
	if emitted != "" {
		fmt.Fprintf(&b, "  Written to %s. Confirm the ones you own in %s (reviewed in a PR) before running probe.\n", emitted, DefaultTargetsFile)
	} else {
		b.WriteString("  Write them with --emit-targets FILE, then confirm the ones you own in " + DefaultTargetsFile + ".\n")
	}
	return []byte(b.String())
}
