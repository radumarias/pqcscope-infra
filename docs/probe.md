# Live probing and probe-target candidates (I1)

Live probing is **opt-in**. `scan` never connects to anything. The separate `probe` command connects only to the targets you list: an explicit `--target`, or the entries marked `confirmed: true` in a targets file that has been reviewed in a pull request. Nothing is probed by default.

## 1. Candidates: `scan --emit-targets FILE`

`scan` suggests targets from the same parse that produces its findings. Candidates are **not findings**: they have no severity, never count toward `--fail-on`, and stay out of SARIF and CBOM. The text report adds one line with the candidate count. `--emit-targets FILE` writes them out as YAML:

```yaml
candidates:
  - host: api.example.com
    port: 443
    protocol: tls
    sni: api.example.com
    evidence:
      - {file: nginx/site.conf, line: 2, extractor: nginx, directive: listen}
      - {file: nginx/site.conf, line: 3, extractor: nginx, directive: server_name}
    confidence: high
    flags: []
    dedupeKey: tls|api.example.com|443|api.example.com
    findingIds: [nginx-ssl-ecdh-curve-classical-only`nginx/site.conf:4]
```

Extractors so far:

- **nginx**: each `server` block's `listen` lines with `ssl` or `quic` (or a block-level `ssl on`), crossed with its `server_name` values. A `listen 80` with no TLS is not a target. `include` is not followed; a block that has one is flagged `include-unresolved`.
- **sshd**: global `ListenAddress` and `Port` lines in `sshd_config`. Lines inside a `Match` block are ignored. `ssh_config` (client) files are skipped, and so is a config with neither directive (the bare default says nothing about the host).

Apache, HAProxy, Envoy, Kubernetes Ingress/Gateway, Terraform listeners and certificate SAN hints are not extracted yet.

**Flags:** `templated`, `unresolved-variable`, `wildcard`, `catch-all` (`_` or a nameless `default_server`), `bind-any` (port only, host unknown), `localhost`, `private-ip`, `default-port-assumed`, `include-unresolved` and `test-path` (test or example directories).

**Confidence:**
- `high`: a concrete DNS name with an explicit port.
- `medium`: an IP address, an assumed port or an unresolved include.
- `low`: no host, or any of the risky flags above.

Candidates are deduplicated on `dedupeKey` (protocol, host, port and SNI, normalised), and their evidence is merged. A finding in the same block is linked as RuleID`File:Line.

## 2. Confirm: `.pqcscope/probe-targets.yaml`

Copy the candidates you own into the targets file, set `confirmed: true`, and get the file reviewed in a pull request:

```yaml
targets:
  - {protocol: tls, host: api.example.com, port: 443, sni: api.example.com, confirmed: true}
  - {protocol: ssh, host: bastion.example.com, port: 22, confirmed: true}
  - {protocol: tls, host: staging.example.com, confirmed: false}   # listed, not probed
```

- Only entries with `confirmed: true` are probed.
- Every entry, confirmed or not, must be exactly one host and one port. A wildcard, CIDR block, address range, list, template or unspecified address (`0.0.0.0`) rejects the whole file.
- Unknown keys are rejected.
- A run is capped at 256 targets.

## 3. Probe: `pqcscope-infra probe`

```
pqcscope-infra probe --targets .pqcscope/probe-targets.yaml
pqcscope-infra probe --target tls://api.example.com:443 --target ssh://bastion.example.com:22
pqcscope-infra probe --target 'tls://192.0.2.10:8443?sni=api.example.com' --format json --fail-on high
```

With neither `--target` nor a confirmed entry, `probe` exits with an error.

Targets are probed one at a time, with a per-connection `--timeout` (default 10s).

**TLS:** three handshakes per target:
1. X25519MLKEM768 only (TLS 1.3).
2. Classical groups only (X25519, P-256, P-384, P-521).
3. Both, hybrid first.

The negotiated version and group are read from the recorded ServerHello with the same parser as offline pcap reading (I4).

| Rating | Meaning |
| --- | --- |
| `pq-preferred` | The mixed handshake negotiates the hybrid, and classical-only clients still connect |
| `pq-required` | Only hybrid handshakes succeed |
| `pq-offered` | The hybrid-only handshake succeeds, but the mixed one negotiates a classical group |
| `classical` | The hybrid-only handshake fails; the endpoint is classical-only |
| `error` | No handshake completed (refused, timeout, not TLS) |

Certificates are not validated, because the probe rates the key exchange only, and no application data is sent.

**SSH:** the probe sends an identification line, reads the server's identification line and KEXINIT, then closes the connection without sending a KEXINIT of its own. The kex shown is what a PQ-capable OpenSSH client would negotiate.
- `pq-preferred`: the server lists a PQ kex first.
- `pq-offered`: it lists one somewhere.
- `classical`: it lists none.

## Rules

| Rule | Severity | Triggers on |
| --- | --- | --- |
| `probe-tls-classical` | high | A TLS endpoint rated `classical` |
| `probe-tls-hybrid-not-preferred` | low | A TLS endpoint rated `pq-offered`: hybrid works, but a classical group is picked when both are offered |
| `probe-ssh-kex-classical` | high | An SSH server whose KEXINIT offers neither `mlkem768x25519-sha256` nor `sntrup761x25519-sha512` |

Findings use the target URL as the file, with line 0. `--format json` prints every per-target result plus the findings. `--fail-on` works as it does for `scan`.

## Decisions

- Probing is a separate command, so `scan` stays offline and side-effect free. There is no flag that turns candidates into probes.
- The tests use only local servers on 127.0.0.1 and never touch the public internet.
- Sources: [RFC 8446](https://www.rfc-editor.org/rfc/rfc8446), [draft-ietf-tls-ecdhe-mlkem](https://datatracker.ietf.org/doc/draft-ietf-tls-ecdhe-mlkem/), [RFC 4253](https://www.rfc-editor.org/rfc/rfc4253#section-7.1), [OpenSSH 10.0 release notes](https://www.openssh.com/txt/release-10.0), NIST IR 8547.
