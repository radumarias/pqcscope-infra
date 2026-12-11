// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package tlsfind

import "strings"

// Line is one non-empty, comment-stripped line of a line-oriented config.
type Line struct {
	N      int    // 1-based line number
	Col    int    // 1-based column of the first non-blank character
	Text   string // trimmed, without the comment
	Indent int    // leading blanks
}

// Lines splits src into lines, drops comments that start with one of
// comment at the start of a line or after a blank, and skips blank lines.
func Lines(src []byte, comment string) []Line {
	var out []Line
	for i, raw := range strings.Split(string(src), "\n") {
		s := strings.TrimRight(raw, "\r")
		for j := 0; j < len(s); j++ {
			if strings.IndexByte(comment, s[j]) >= 0 && (j == 0 || s[j-1] == ' ' || s[j-1] == '\t') {
				s = s[:j]
				break
			}
		}
		t := strings.TrimLeft(s, " \t")
		indent := len(s) - len(t)
		t = strings.TrimSpace(t)
		if t == "" {
			continue
		}
		out = append(out, Line{N: i + 1, Col: indent + 1, Text: t, Indent: indent})
	}
	return out
}

// KeyValue splits "key = value", "key=value", "key: value" or, when sep
// allows a blank, "key value". The value is trimmed and unquoted.
func KeyValue(t, seps string) (key, value string, ok bool) {
	i := strings.IndexAny(t, seps)
	if i <= 0 {
		return "", "", false
	}
	key = strings.TrimSpace(t[:i])
	value = strings.TrimSpace(t[i+1:])
	value = strings.TrimLeft(value, "=: \t")
	value = strings.Trim(strings.TrimSpace(value), "\"'")
	return key, value, key != ""
}
