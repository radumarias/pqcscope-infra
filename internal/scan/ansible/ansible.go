// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

// Package ansible finds Ansible playbooks, roles and inventories that
// configure quantum-vulnerable key exchange for the services they manage:
//
//   - variables named like a TLS group setting (ssl_ecdh_curve, *_curves,
//     *_tls_groups) or an SSH key-exchange setting (ssh_kex, *kexalgorithms*,
//     *kex_algorithms*) whose value lists no hybrid post-quantum group;
//   - string values (lineinfile line, blockinfile block, copy content, or any
//     multi-line string) that contain an nginx, OpenSSH, HAProxy or Apache
//     directive; those are checked with that surface's detector and keep its
//     rule id, located at the YAML line that writes them.
//
// Jinja2 expressions are never evaluated: a value with {{ }} is skipped.
// Templates under templates/ are scanned by the surface detectors directly.
package ansible

import (
	"bytes"
	"path"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/radumarias/pqcscope-infra/internal/result"
	"github.com/radumarias/pqcscope-infra/internal/rules"
	"github.com/radumarias/pqcscope-infra/internal/scan/apache"
	"github.com/radumarias/pqcscope-infra/internal/scan/haproxy"
	"github.com/radumarias/pqcscope-infra/internal/scan/nginx"
	"github.com/radumarias/pqcscope-infra/internal/scan/sshd"
	"github.com/radumarias/pqcscope-infra/internal/scan/tlsfind"
	"github.com/radumarias/pqcscope-infra/internal/tlsgroups"
)

var ansibleDirs = map[string]bool{
	"roles": true, "playbooks": true, "group_vars": true, "host_vars": true,
	"inventory": true, "inventories": true, "ansible": true,
}

var (
	playRE = regexp.MustCompile("(?m)^- hosts:\\s")
	k8sRE  = regexp.MustCompile("(?m)^apiVersion:\\s")
)

// Likely reports whether rel/src look like Ansible content. Kubernetes
// manifests (a top-level apiVersion) never are.
func Likely(rel string, src []byte) bool {
	if k8sRE.Match(src) {
		return false
	}
	for _, seg := range strings.Split(path.Dir(strings.ToLower(rel)), "/") {
		if ansibleDirs[seg] {
			return true
		}
	}
	return bytes.Contains(src, []byte("ansible.builtin.")) || playRE.Match(src)
}

const groupFix = "Drop the variable so the template keeps the library default group list (X25519MLKEM768 first on OpenSSL 3.5+), " +
	"or put X25519MLKEM768 first in it. Source: https://blog.nginx.org/blog/pqc-nginx"

const kexFix = "Add mlkem768x25519-sha256 (OpenSSH 9.9+) and sntrup761x25519-sha512 to the front of the list, or drop the variable to keep the OpenSSH defaults. " +
	"Source: https://www.openssh.com/txt/release-10.0"

// Analyze returns the findings for one Ansible YAML file.
func Analyze(rel string, src []byte) []result.Result {
	var out []result.Result
	dec := yaml.NewDecoder(bytes.NewReader(src))
	for docs := 0; docs < 1000; docs++ {
		var doc yaml.Node
		if dec.Decode(&doc) != nil {
			break
		}
		stack := []*yaml.Node{&doc}
		for len(stack) > 0 {
			n := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			if n.Kind == yaml.MappingNode {
				for i := 0; i+1 < len(n.Content); i += 2 {
					out = append(out, pair(rel, n.Content[i], n.Content[i+1])...)
				}
			}
			stack = append(stack, n.Content...)
		}
	}
	return out
}

func pair(rel string, k, v *yaml.Node) []result.Result {
	key := strings.ToLower(k.Value)
	switch {
	case kexKey(key):
		list := joined(v, ",")
		if list == "" || tlsgroups.IsTemplate(list) {
			return nil
		}
		rule, algo, detail := sshd.Classify(list)
		var msg string
		switch rule {
		case rules.SSHClassicalOnly:
			rule = rules.AnsibleKexClassical
			msg = "hybrid post-quantum key exchange omitted: " + k.Value + " = \"" + list + "\" lists no mlkem768x25519-sha256 or sntrup761x25519-sha512. " +
				algo + " is classically secure but quantum-vulnerable (Shor); recorded sessions are exposed to harvest-now-decrypt-later."
		case rules.SSHHybridRemoved:
			rule = rules.AnsibleKexRemoved
			msg = "hybrid post-quantum key exchange disabled: " + k.Value + " = \"" + list + "\" removes " + detail + "."
		default:
			return nil
		}
		return []result.Result{tlsfind.Build(rule, rel, k.Line, k.Column, k.Value, algo, "", msg, kexFix)}
	case groupKey(key):
		list := joined(v, ":")
		if list == "" || tlsgroups.IsTemplate(list) {
			return nil
		}
		return tlsfind.Groups{File: rel, Line: k.Line, Col: k.Column, API: k.Value, List: list,
			ClassicalRule: rules.AnsibleGroupsClassical, RemovedRule: rules.AnsibleGroupsRemoved, Fix: groupFix}.Check()
	}
	if v.Kind == yaml.ScalarNode && v.Tag == "!!str" && (key == "line" || key == "block" || key == "content" || strings.Contains(v.Value, "\n")) {
		return embedded(rel, v)
	}
	return nil
}

func kexKey(k string) bool {
	return strings.Contains(k, "kexalgorithms") || strings.Contains(k, "kex_algorithms") || k == "ssh_kex" || k == "sshd_kex" || k == "ssh_kex_algorithms"
}

func groupKey(k string) bool {
	return strings.Contains(k, "ecdh_curve") || strings.HasSuffix(k, "_curves") || k == "curves" ||
		strings.HasSuffix(k, "tls_groups") || strings.HasSuffix(k, "ssl_groups")
}

// joined returns a scalar's value or a sequence of scalars joined by sep.
func joined(v *yaml.Node, sep string) string {
	switch v.Kind {
	case yaml.ScalarNode:
		return strings.TrimSpace(v.Value)
	case yaml.SequenceNode:
		var parts []string
		for _, n := range v.Content {
			if n.Kind != yaml.ScalarNode {
				return ""
			}
			parts = append(parts, strings.TrimSpace(n.Value))
		}
		return strings.Join(parts, sep)
	}
	return ""
}

// embedded runs the line-oriented detectors over a string that an Ansible
// task writes into a config file.
func embedded(rel string, v *yaml.Node) []result.Result {
	if strings.Contains(v.Value, "{{") {
		return nil
	}
	src := []byte(v.Value)
	var found []result.Result
	if nginx.Likely(src) {
		found = append(found, nginx.Analyze(rel, src)...)
	}
	if sshd.Likely(src) {
		found = append(found, sshd.Analyze(rel, src)...)
	}
	if haproxy.Likely(src) {
		found = append(found, haproxy.Analyze(rel, src)...)
	}
	if apache.Likely(src) {
		found = append(found, apache.Analyze(rel, src)...)
	}
	base := v.Line
	if v.Style == yaml.LiteralStyle || v.Style == yaml.FoldedStyle {
		base++
	}
	for i := range found {
		r := &found[i]
		if r.Line == 1 && base == v.Line {
			r.Column = v.Column + r.Column - 1
		} else {
			r.Column = 0
		}
		r.Line = base + r.Line - 1
		r.Message = "written by an Ansible task: " + r.Message
	}
	return found
}
