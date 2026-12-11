# Vendored CycloneDX 1.7 JSON schemas

Test-only copies of the official CycloneDX 1.7 JSON schema, used by
`internal/report/cbom` to validate every CBOM the tool writes.

| File | Upstream | License |
|------|----------|---------|
| `bom-1.7.schema.json`, `spdx.schema.json`, `jsf-0.82.schema.json`, `cryptography-defs.schema.json` | https://github.com/CycloneDX/specification/tree/master/schema (copied from the pqcscope repository's vendored, unmodified copy, fetched 2026-12-07) | Apache-2.0, Copyright OWASP Foundation / CycloneDX contributors |

The validator is `github.com/santhosh-tekuri/jsonschema/v6` (draft-07, with the
schemas registered under their `$id` URLs). Nothing here is compiled into the
binary.
