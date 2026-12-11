// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

// Package envoy finds Envoy bootstrap and xDS configuration (YAML or JSON)
// that leaves hybrid post-quantum key exchange out: tls_params.ecdh_curves
// with only classical curves, and tls_maximum_protocol_version below TLS 1.3.
// Both snake_case and the camelCase JSON names are read.
package envoy

import (
	"bytes"
	"errors"
	"io"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/radumarias/pqcscope-infra/internal/result"
	"github.com/radumarias/pqcscope-infra/internal/rules"
	"github.com/radumarias/pqcscope-infra/internal/scan/tlsfind"
	"github.com/radumarias/pqcscope-infra/internal/tlsgroups"
)

// Likely reports whether the contents look like Envoy TLS parameters.
func Likely(src []byte) bool {
	return keyRE.Match(src)
}

// keyRE matches tls_params or tlsParams used as a YAML or JSON key, not as a
// word in prose.
var keyRE = regexp.MustCompile("(?m)(^\\s*-?\\s*|[{,]\\s*)\"?(tls_params|tlsParams)\"?\\s*:")

const curveFix = "Remove ecdh_curves to use Envoy's defaults, or list X25519MLKEM768 first, for example: ecdh_curves: [X25519MLKEM768, X25519, P-256]. " +
	"Source: https://www.envoyproxy.io/docs/envoy/latest/api-v3/extensions/transport_sockets/tls/v3/common.proto"

const maxFix = "Remove tls_maximum_protocol_version or set it to TLSv1_3. " +
	"Source: https://www.envoyproxy.io/docs/envoy/latest/api-v3/extensions/transport_sockets/tls/v3/common.proto"

// Analyze returns the findings for one Envoy configuration file.
func Analyze(path string, src []byte) []result.Result {
	var out []result.Result
	dec := yaml.NewDecoder(bytes.NewReader(src))
	for docs := 0; docs < 1000; docs++ {
		var doc yaml.Node
		if err := dec.Decode(&doc); err != nil {
			if !errors.Is(err, io.EOF) {
				break
			}
			break
		}
		walk(&doc, func(k, v *yaml.Node) {
			if (k.Value != "tls_params" && k.Value != "tlsParams") || v.Kind != yaml.MappingNode {
				return
			}
			for i := 0; i+1 < len(v.Content); i += 2 {
				key, val := v.Content[i], v.Content[i+1]
				switch key.Value {
				case "ecdh_curves", "ecdhCurves":
					if val.Kind != yaml.SequenceNode {
						continue
					}
					var names []string
					for _, n := range val.Content {
						names = append(names, n.Value)
					}
					shown := strings.Join(names, ", ")
					if tlsgroups.IsTemplate(shown) {
						continue
					}
					out = append(out, tlsfind.Groups{File: path, Line: key.Line, Col: key.Column, API: "tls_params." + key.Value,
						List: shown, Normalized: strings.Join(names, ":"),
						ClassicalRule: rules.EnvoyCurvesClassical, RemovedRule: rules.EnvoyCurvesRemoved, Fix: curveFix}.Check()...)
				case "tls_maximum_protocol_version", "tlsMaximumProtocolVersion":
					if tlsfind.Below13(val.Value) {
						out = append(out, tlsfind.MaxBelow13(rules.EnvoyMaxBelow13, path, key.Line, key.Column, "tls_params."+key.Value, val.Value, maxFix))
					}
				}
			}
		})
	}
	return out
}

func walk(root *yaml.Node, fn func(k, v *yaml.Node)) {
	stack := []*yaml.Node{root}
	for len(stack) > 0 {
		n := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if n.Kind == yaml.MappingNode {
			for i := 0; i+1 < len(n.Content); i += 2 {
				fn(n.Content[i], n.Content[i+1])
			}
		}
		stack = append(stack, n.Content...)
	}
}
