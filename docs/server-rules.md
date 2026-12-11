# Reverse proxy, web server and Ansible rules

Week 4 surfaces. Every rule is **high** with priority **hndl**, matching the nginx and OpenSSH rules: each one means hybrid post-quantum key exchange (X25519MLKEM768) is not negotiated, so recorded traffic is exposed to harvest-now-decrypt-later. The groups named are classically secure but quantum-vulnerable.

A protocol ceiling below TLS 1.3 gets the same severity as a classical-only group list, because hybrid ML-KEM groups are defined for TLS 1.3 only. That follows the Istio and Traefik rules.

| Rule | Surface | Triggers on |
| --- | --- | --- |
| `haproxy-curves-classical-only` | HAProxy | `ssl-default-bind-curves`, `ssl-default-server-curves`, or `curves` on `bind`/`server`/`default-server` lines with only classical groups |
| `haproxy-curves-hybrid-removed` | HAProxy | A curves list that removes an ML-KEM hybrid (`-X25519MLKEM768`) |
| `haproxy-ssl-max-ver-below-tls13` | HAProxy | `ssl-max-ver TLSv1.0/1.1/1.2`, `no-tlsv13`, `force-tlsv1x` or `force-sslv3` on bind/server/`ssl-default-*-options` lines |
| `apache-openssl-groups-classical-only` | Apache httpd | `SSLOpenSSLConfCmd Curves` or `Groups` with only classical groups |
| `apache-openssl-groups-hybrid-removed` | Apache httpd | The same with a removed hybrid |
| `apache-sslprotocol-no-tls13` | Apache httpd | An `SSLProtocol` value whose resulting set (`all`, `+` and `-` evaluated) lacks TLSv1.3 |
| `caddy-tls-curves-classical-only` | Caddy | `curves` inside a `tls { }` block, or a JSON connection policy's `curves` array, with only classical curves |
| `caddy-tls-protocols-below-tls13` | Caddy | `protocols <min> <max>` with max below tls1.3, or JSON `protocol_max` |
| `envoy-ecdh-curves-classical-only` | Envoy | `tls_params.ecdh_curves` (or `tlsParams.ecdhCurves`) with only classical curves |
| `envoy-ecdh-curves-hybrid-removed` | Envoy | The same with a removed hybrid |
| `envoy-tls-max-version-below-tls13` | Envoy | `tls_maximum_protocol_version` TLSv1_0, TLSv1_1 or TLSv1_2 |
| `ansible-tls-groups-classical-only` | Ansible | A variable named like a TLS group setting (`*ecdh_curve*`, `*_curves`, `*tls_groups`, `*ssl_groups`) with only classical groups |
| `ansible-tls-groups-hybrid-removed` | Ansible | The same with a removed hybrid |
| `ansible-ssh-kex-classical-only` | Ansible | A variable named like an SSH key-exchange setting (`ssh_kex`, `*kexalgorithms*`, `*kex_algorithms*`) with no hybrid |
| `ansible-ssh-kex-hybrid-removed` | Ansible | The same with `-` removing a hybrid |

## Which files are read

- **HAProxy:** `haproxy*` files (including `haproxy.cfg.j2`) and `*.cfg` under a `haproxy/` directory. HAProxy and Apache directives are also checked in every generic config file the nginx detector reads (`.conf`, `.inc`, `.j2`, `.tpl` and similar), since the three share extensions.
- **Apache httpd:** any of those generic config files that contains `SSLOpenSSLConfCmd` or `SSLProtocol`.
- **Caddy:** `Caddyfile*` and `*.caddyfile`. Also `caddy*.json` files that contain `tls_connection_policies`.
- **Envoy:** `.yaml`, `.yml` and `.json` files with a `tls_params`/`tlsParams` key.
- **Ansible:** `.yaml` and `.yml` files under `roles/`, `playbooks/`, `group_vars/`, `host_vars/`, `inventory/` or `ansible/`. Also any file with a top-level `- hosts:` play or an `ansible.builtin.` module. Kubernetes manifests (a top-level `apiVersion:`) are never treated as Ansible.

  String values that a task writes into a config file are checked with that file's own detector, and the finding keeps that detector's rule id, located at the YAML line. That covers `lineinfile line`, `blockinfile block`, `copy content`, and any multi-line string, for nginx, OpenSSH, HAProxy and Apache directives. Templates under `templates/` are scanned as config files directly.

YAML and JSON files count as analysed config files only when one of these detectors recognises them.

## Decisions and limits

- Values that contain a template or variable (`{{ }}`, `${...}`) are skipped, never guessed.
- Includes are not followed. Apache `Define`/`<If>` blocks and HAProxy environment variables are not evaluated.
- Caddy `curves` only counts inside a `tls` block.
- Apache `SSLProtocol all` is taken to include TLSv1.3, as httpd 2.4.36 and later with OpenSSL 1.1.1 do.
- Ansible variable names are matched by convention (nginx, HAProxy and the dev-sec `ssh_hardening` role). `curve` in the singular is ignored on purpose, because it is the key-generation parameter of `openssl_privatekey`, not a TLS group list.

Sources: [HAProxy configuration manual](https://docs.haproxy.org/3.2/configuration.html), [Apache mod_ssl](https://httpd.apache.org/docs/2.4/mod/mod_ssl.html), [OpenSSL SSL_CONF_cmd](https://docs.openssl.org/3.5/man3/SSL_CONF_cmd/), [Caddy tls directive](https://caddyserver.com/docs/caddyfile/directives/tls), [Envoy TlsParameters](https://www.envoyproxy.io/docs/envoy/latest/api-v3/extensions/transport_sockets/tls/v3/common.proto), [draft-ietf-tls-ecdhe-mlkem](https://datatracker.ietf.org/doc/draft-ietf-tls-ecdhe-mlkem/), NIST IR 8547.
