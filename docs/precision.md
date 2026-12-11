# Precision triage (v0.1.0)

The roadmap's target is 90% precision on the labelled fixture set. The fixture tree is labelled with `# FLAG: <rule>` comments, and `TestFixturePrecisionAndRecall` requires the findings to match the labels exactly, so it stays at **100% precision and 100% recall**. Any unlabelled finding, or a missing one, fails CI.

To find false positives outside the fixtures, the config detectors were also run against public repositories that contain real configs. Shallow clones were taken on 11 December 2026 (Europe/Bucharest):

| Corpus | Config findings | Triage |
| --- | --- | --- |
| strongswan/strongswan (`testing/`) | 804 IKE classical-only, 244 IKEv1 | One false-negative class found and fixed: `ke1_modp4096` (a classical additional key exchange) had been read as post-quantum. After the fix, sampled findings are true: the test scenarios do use classical-only proposals or IKEv1. Proposals with `ke1_mlkem768` etc. stay silent. |
| strongswan/strongswan (`testing/hosts`) | 1 OpenSSH | True: `KexAlgorithms curve25519-sha256` |
| haproxy/haproxy | 0 config; certificate findings only | Reg-test certificates and keys, all true. HAProxy curves in `.vtc` test files are not scanned (not configs) |
| OpenVPN/openvpn | 0 config; certificate findings only | Sample keys and certificates, all true |
| caddyserver/caddy | 0 config; certificate findings only | Test certificates, true |
| envoyproxy/examples | 0 config; certificate findings only | Example certificates and keys, true |
| dev-sec/ansible-collection-hardening, geerlingguy/ansible-role-nginx | 0 | Per-OS default key-exchange lists live in variables such as `ssh_kex_66_default`, which the Ansible rules deliberately do not match. Those are version-dependent defaults the role chooses between, not a user's setting |

No false positive was found in the config rules. Certificate findings in these repositories are committed test material and are reported on purpose.

## Precision rules kept in the code

- A list is reported only when every entry is recognised. An unknown name, a template or variable (`{{ }}`, `${...}`), `DEFAULT` or `auto` silences it.
- Detectors that share extensions (`.conf`, `.j2`, ...) each gate on their own directive names. PostgreSQL group settings need `=` so they cannot match nginx syntax.
- YAML is Ansible only with Ansible structure, never with a top-level `apiVersion`. Envoy needs a `tls_params` key, not the word in prose, so generated reports in a repository are not re-read as configs.
- `TestEveryRuleDocumented` fails when a rule id is missing from `docs/`.
