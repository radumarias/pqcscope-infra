# Fixture: Azure Key Vault keys and certificates.

resource "azurerm_key_vault_key" "rsa" {
  name         = "rsa"
  key_vault_id = azurerm_key_vault.kv.id
  key_type     = "RSA"
  key_size     = 2048
  key_opts     = ["sign", "verify"]
}

resource "azurerm_key_vault_key" "ec" {
  name         = "ec"
  key_vault_id = azurerm_key_vault.kv.id
  key_type     = "EC-HSM"
  curve        = "P-256"
  key_opts     = ["sign", "verify"]
}

resource "azurerm_key_vault_key" "sym" {
  name         = "sym"
  key_vault_id = azurerm_managed_hardware_security_module.hsm.id
  key_type     = "oct-HSM"
  key_size     = 256
  key_opts     = ["wrapKey", "unwrapKey"]
}

resource "azurerm_key_vault_certificate" "web" {
  name         = "web"
  key_vault_id = azurerm_key_vault.kv.id
  certificate_policy {
    issuer_parameters {
      name = "Self"
    }
    key_properties {
      exportable = true
      key_type   = "EC"
      curve      = "P-384"
      reuse_key  = false
    }
    secret_properties {
      content_type = "application/x-pkcs12"
    }
  }
}
