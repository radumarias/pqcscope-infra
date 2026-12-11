# Group-list ratings and stack pinning (I2)

## Ratings

Every group-list setting the config detectors read gets one capability rating. Ratings are **not findings**: they have no severity, never count toward the summary line, and never trigger `--fail-on`. The text report lists them under "Group-list and stack ratings". SARIF and CBOM carry findings only.

| Rating | Meaning | Where it comes from |
| --- | --- | --- |
| `pq-on` | An explicit list offers an ML-KEM hybrid (X25519MLKEM768, SecP256r1MLKEM768, ...) or, for OpenSSH, `mlkem768x25519-sha256`/`sntrup761x25519-sha512` | nginx, OpenSSH, HAProxy, Apache, Caddy, Envoy, OpenVPN, PostgreSQL and Ansible variables |
| `pq-available` | A pinned stack whose defaults offer a hybrid, as long as no explicit setting overrides them | `go.mod` go 1.24+, golang 1.24+ images, alpine 3.22+, debian trixie+, ubuntu 25.10+ |
| `classical-only` | The setting or stack cannot negotiate a hybrid. Each one mirrors a finding, whose rule id is shown | Every `*-classical-only`, `*-hybrid-removed` and TLS 1.3 ceiling finding, IKEv1, WireGuard without a PSK, and the stack rules below |

A list that offers a hybrid and also removes it, or that names an unknown group, gets no rating, the same as it gets no finding.

## Stack-pinning rules

| Rule | Severity | Triggers on |
| --- | --- | --- |
| `go-mod-godebug-tlsmlkem-disabled` | high | `godebug tlsmlkem=0` in `go.mod` (single line or block) |
| `go-mod-go-version-before-1.24` | medium | A `go` line below 1.24 with no `godebug tlsmlkem=1`. GODEBUG defaults follow the main module's go line, so `tlsmlkem` defaults to 0 even with a newer toolchain. Only main modules matter, which the message says |
| `container-base-image-openssl-before-3.5` | medium | `FROM` alpine below 3.22, debian bookworm/bullseye/buster (12/11/10), ubuntu 25.04 and older. These ship an OpenSSL without ML-KEM, so servers that link the system OpenSSL cannot offer X25519MLKEM768 |
| `container-golang-image-before-1.24` | medium | `FROM golang:1.23` or older |

Decisions:

- Only images whose OpenSSL or Go version is documented are rated. `latest`, variables (`${BASE}`), digests without a tag, and images not in the table (`nginx`, `haproxy` and other application images) are left alone. Mapping their tags to OpenSSL builds would be guesswork.
- A stack rating does not override a config rating: an explicit classical-only list is still classical-only on a pq-available stack. The two are reported side by side, and reconciling them per deployment is left to the reader.
- Kubernetes-side settings (ingress-nginx, Istio, Traefik) keep their findings, but get no pq-on rating yet.

Sources: [Go GODEBUG](https://go.dev/doc/godebug), [Go 1.24 crypto/tls](https://go.dev/doc/go1.24#cryptotlspkgcryptotls), [OpenSSL 3.5 notes](https://openssl-library.org/news/openssl-3.5-notes/), [Alpine 3.22](https://alpinelinux.org/posts/Alpine-3.22.0-released.html), Debian and Ubuntu OpenSSL package pages, NIST IR 8547.
