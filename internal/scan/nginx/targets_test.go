// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package nginx

import (
	"fmt"
	"strings"
	"testing"
)

func TestTargets(t *testing.T) {
	src := []byte(`http {
  server {
    listen 80;
    server_name plain.example.com;
  }
  server {
    listen 443 ssl;
    listen [::]:443 ssl;
    server_name api.example.com www.example.com;
    location / { proxy_pass http://backend; }
    ssl_ecdh_curve X25519;
  }
  server {
    listen 10.0.0.5:8443 ssl default_server;
    server_name _;
  }
  server {
    server_name legacy.example.com;
    listen 443;
    ssl on;
    include snippets/tls.conf;
  }
}
`)
	var got []string
	for _, c := range Targets("nginx.conf", src) {
		got = append(got, fmt.Sprintf("%s:%d sni=%s %v [%d-%d]", c.Host, c.Port, c.SNI, c.Flags, c.Scope[0].Start, c.Scope[0].End))
	}
	want := []string{
		"api.example.com:443 sni=api.example.com [] [6-12]",
		"www.example.com:443 sni=www.example.com [] [6-12]",
		"api.example.com:443 sni=api.example.com [] [6-12]",
		"www.example.com:443 sni=www.example.com [] [6-12]",
		"10.0.0.5:8443 sni= [catch-all] [13-16]",
		"legacy.example.com:443 sni=legacy.example.com [include-unresolved] [17-22]",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}
