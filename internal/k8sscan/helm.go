// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package k8sscan

import (
	"regexp"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// Unresolved replaces a template expression the scanner cannot evaluate. A
// field whose value contains it is not assessed.
const Unresolved = "PQCSCOPE_UNRESOLVED"

var (
	actionOnlyLine = regexp.MustCompile("^\\s*\\{\\{.*\\}\\}\\s*$")
	valuesRef      = regexp.MustCompile("\\{\\{-?\\s*\\.Values\\.([A-Za-z0-9_.-]+)\\s*(?:\\|\\s*default\\s+(\"[^\"]*\"|[A-Za-z0-9_.-]+)\\s*)?(\\|\\s*(?:quote|squote)\\s*)?-?\\}\\}")
	anyAction      = regexp.MustCompile("\\{\\{.*?\\}\\}")
)

// render turns a Helm template into YAML the scanner can read, keeping line
// numbers: lines that hold only a template action become blank, .Values
// references are filled in from values, and other expressions become
// Unresolved.
func render(src []byte, values *yaml.Node) []byte {
	lines := strings.Split(string(src), "\n")
	for i, l := range lines {
		if actionOnlyLine.MatchString(l) {
			lines[i] = ""
			continue
		}
		l = valuesRef.ReplaceAllStringFunc(l, func(m string) string {
			sub := valuesRef.FindStringSubmatch(m)
			v, ok := lookupValue(values, sub[1])
			if !ok && sub[2] != "" {
				v, ok = strings.Trim(sub[2], "\""), true
			}
			if !ok {
				return Unresolved
			}
			if sub[3] != "" {
				return strconv.Quote(v)
			}
			return v
		})
		lines[i] = anyAction.ReplaceAllString(l, Unresolved)
	}
	return []byte(strings.Join(lines, "\n"))
}

// lookupValue returns the scalar at a dotted path in a values document.
func lookupValue(values *yaml.Node, dotted string) (string, bool) {
	if values == nil {
		return "", false
	}
	n := get(values, strings.Split(dotted, ".")...)
	if n == nil || n.Kind != yaml.ScalarNode || n.Tag == "!!null" {
		return "", false
	}
	return n.Value, true
}
