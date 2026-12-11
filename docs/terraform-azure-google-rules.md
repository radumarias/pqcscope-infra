# Terraform rules: Azure and Google Cloud

| Rule | Severity | Triggers on |
| --- | --- | --- |
| `azurerm-key-vault-key-quantum-vulnerable` | medium | `azurerm_key_vault_key.key_type` RSA, RSA-HSM, EC or EC-HSM (`oct` keys are symmetric and ignored) |
| `azurerm-key-vault-certificate-key-quantum-vulnerable` | medium | `azurerm_key_vault_certificate.certificate_policy.key_properties.key_type` RSA or EC |
| `google-kms-crypto-key-quantum-vulnerable` | medium | `google_kms_crypto_key.version_template.algorithm` `RSA_*` or `EC_SIGN_*`. The message adds a harvest-now-decrypt-later note for `RSA_DECRYPT_*` |
| `google-privateca-ca-ecdsa-p256` | critical (self-signed root, the default `type`) / high (`SUBORDINATE`) | `google_privateca_certificate_authority.key_spec.algorithm` `EC_P256_SHA256`. Chrome's CA P-256 distrust, like the other P-256 CA rules |
| `google-privateca-ca-key-quantum-vulnerable` | medium | The same attribute with any other RSA or EC algorithm |

Severities follow the AWS ACM and `tls_private_key` rules: a quantum-vulnerable key is medium, and a P-256 CA follows the Chrome distrust convention. Attributes that do not resolve offline are listed as Not assessed. A CA whose key is a `cloud_kms_key_version` is Not assessed too, because the algorithm lives on the KMS key.

## Research, not implemented

The roadmap says not to invent vendor APIs, so these are left until their post-quantum options are documented:

- `azurerm_application_gateway` `ssl_policy` and Azure Front Door TLS policies. No documented ML-KEM or hybrid policy name to recommend yet.
- `google_compute_ssl_policy`. Profiles and the minimum TLS version do not select key-exchange groups, and Google documents no Terraform knob for hybrid key exchange.
- Azure Key Vault and Managed HSM post-quantum key types. None are documented yet.

Sources: [Key Vault keys](https://learn.microsoft.com/en-us/azure/key-vault/keys/about-keys), [azurerm_key_vault_key](https://registry.terraform.io/providers/hashicorp/azurerm/latest/docs/resources/key_vault_key), [azurerm_key_vault_certificate](https://registry.terraform.io/providers/hashicorp/azurerm/latest/docs/resources/key_vault_certificate), [Cloud KMS algorithms](https://cloud.google.com/kms/docs/algorithms), [google_kms_crypto_key](https://registry.terraform.io/providers/hashicorp/google/latest/docs/resources/kms_crypto_key), [google_privateca_certificate_authority](https://registry.terraform.io/providers/hashicorp/google/latest/docs/resources/privateca_certificate_authority), NIST IR 8547.
