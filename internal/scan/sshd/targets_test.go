// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package sshd

import (
	"fmt"
	"strings"
	"testing"
)

func TestTargets(t *testing.T) {
	src := []byte("Port 2222\nListenAddress 192.0.2.7\nListenAddress [2001:db8::1]:22\nKexAlgorithms curve25519-sha256\nMatch User git\n  Port 9999\n  ListenAddress 198.51.100.1\n")
	var got []string
	for _, c := range Targets("etc/ssh/sshd_config", src) {
		got = append(got, fmt.Sprintf("%s:%d %v %d-%d", c.Host, c.Port, c.Flags, c.Scope[0].Start, c.Scope[0].End))
	}
	want := "192.0.2.7:2222 [] 1-4\n2001:db8::1:22 [] 1-4"
	if strings.Join(got, "\n") != want {
		t.Errorf("got\n%s", strings.Join(got, "\n"))
	}
	if c := Targets("etc/ssh/ssh_config", src); c != nil {
		t.Errorf("ssh_config yielded %v", c)
	}
	if c := Targets("sshd_config", []byte("KexAlgorithms curve25519-sha256\n")); c != nil {
		t.Errorf("default-only config yielded %v", c)
	}
	if c := Targets("sshd_config", []byte("Port 2200\n")); len(c) != 1 || c[0].Host != "" || c[0].Flags[0] != "bind-any" {
		t.Errorf("port-only config yielded %+v", c)
	}
}
