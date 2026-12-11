# Hybrid key-exchange rules (nginx and OpenSSH)

These rules find configuration that **omits or removes hybrid post-quantum key exchange**. They are rule-based, with no LLM, and they prefer a miss to a false alarm.

P-256, X25519 and the other classical groups are classically secure, with no confirmed classical break, but quantum-vulnerable (Shor). A list that offers only those groups leaves recorded traffic exposed to harvest-now-decrypt-later, so the finding is **high**. NIST IR 8547 (final, 27 October 2026) deprecates quantum-vulnerable key establishment after 2030 and disallows it after 2035.

| Rule id | Fires when | Severity |
| --- | --- | --- |
| `nginx-ssl-ecdh-curve-classical-only` | `ssl_ecdh_curve` names only classical groups (or only the pre-standard draft Kyber group) | high |
| `nginx-ssl-ecdh-curve-hybrid-removed` | `ssl_ecdh_curve` removes an ML-KEM group with a `-` or `!` prefix | high |
| `openssh-kex-algorithms-classical-only` | `KexAlgorithms` is a plain list with only classical key exchange | high |
| `openssh-kex-algorithms-hybrid-removed` | `KexAlgorithms -…` removes `mlkem768x25519-sha256` or `sntrup761x25519-sha512` | high |

## nginx `ssl_ecdh_curve`

Source: [PQC in NGINX](https://blog.nginx.org/blog/pqc-nginx) (updated 4 December 2026) and the [ngx_http_ssl_module reference](https://nginx.org/en/docs/http/ngx_http_ssl_module.html#ssl_ecdh_curve).

- Without `ssl_ecdh_curve`, nginx uses the OpenSSL default group list, which on OpenSSL 3.5 or later starts with `X25519MLKEM768`.
- An explicit list replaces that default. The blog's own example, `ssl_ecdh_curve X25519:prime256v1:secp384r1;`, removes the hybrid.
- `auto` keeps the library list and is not reported.
- A list is silent as soon as it names any ML-KEM group (`?X25519MLKEM768/X25519:secp384r1:prime256v1`, `SecP256r1MLKEM768:X25519`, …). The `/` tier separator and the `?`, `*` and `-` prefixes are OpenSSL 3.5 syntax, as shown in the blog.
- The remediation text says to remove the directive or put the hybrid first. It notes that the hybrid needs OpenSSL 3.5 or later, as the blog does.

## OpenSSH `KexAlgorithms`

Sources: OpenSSH release notes [9.0](https://www.openssh.com/txt/release-9.0) (`sntrup761x25519-sha512@openssh.com` becomes the default), [9.9](https://www.openssh.com/txt/release-9.9) (`mlkem768x25519-sha256` available; the plain name `sntrup761x25519-sha512`) and [10.0](https://www.openssh.com/txt/release-10.0) (`mlkem768x25519-sha256` becomes the default).

- A plain list replaces the defaults. With only classical names it is reported.
- `+list` (append) and `^list` (place first) extend the defaults and are not reported.
- `-list` is reported only when a removed pattern matches a hybrid name. OpenSSH `*` and `?` wildcards are honoured, so `-*` is reported and `-diffie-hellman-*` is not.
- Both `sntrup761x25519-sha512` and its `@openssh.com` form count as hybrid.
- The remediation text suggests removing the line or adding `^mlkem768x25519-sha256`. It does not name any other key exchange.

## What it will not report (by design)

- **Unrecognised group or algorithm names.** Any name the rule does not know silences the whole list.
- **Template placeholders and variables.** `$x`, `${x}`, `{{ x }}` and `<% x %>` in the value are skipped. The directive is still found in a `.j2` template when its value is a literal.
- **Comments and quoted text.** nginx `#` comments and strings that merely contain the directive are not directives.
- **A directive that is not a single `;`-terminated statement.** Missing semicolons, block openers and extra arguments are skipped.

## Known limits

- It reads configuration text, not the running binary. nginx linked with OpenSSL older than 3.5 cannot offer `X25519MLKEM768` whatever the config says. A distribution crypto policy can also leave the hybrid out; the NGINX blog names RHEL 9 and Amazon Linux 2023. A "clean" result is therefore not proof that hybrid key exchange is active.
- nginx `include` is not followed. Each file is judged on its own, and `ssl_conf_command Groups …` is not parsed yet.
- OpenSSH `Match` blocks, `Include`, and `-o KexAlgorithms=…` command-line use are not evaluated. Each `KexAlgorithms` line is judged alone, so a later line that overrides an earlier one is not modelled.
- Files are picked by name: `*.conf`, `*.j2`, `*.tpl`, `*.tmpl`, `*.template`, `nginx*`, extensionless files under `nginx`, `conf.d`, `sites-available`, `sites-enabled` or `snippets`, and `sshd_config*`, `ssh_config*` and `*.conf` under `sshd_config.d` or `ssh_config.d`. nginx text inside Kubernetes ConfigMaps, Helm values or Dockerfiles is not scanned yet.
- A correctly configured hybrid list is not reported as an inventory (info) entry yet. The CBOM lists findings, not every configured algorithm.

## Tests

`testdata/` holds labelled fixtures. A `# FLAG: <rule-id>` comment marks the directive on the next line. `internal/scan` requires the findings to equal the labels exactly, so an unlabelled finding is a false positive and a missing one a false negative. `testdata/golden/scan.txt` is the golden text report; regenerate it with `UPDATE_GOLDEN=1 go test ./internal/report`.
