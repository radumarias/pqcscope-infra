# Fixture: hashicorp/tls keys, self-signed certificates and requests.

# Acceptance case 3: an RSA tls_private_key.
resource "tls_private_key" "rsa4096" {
  algorithm = "RSA"
  rsa_bits  = 4096
}

# rsa_bits unset: the provider default is 2048.
resource "tls_private_key" "rsa_default" {
  algorithm = "RSA"
}

resource "tls_private_key" "rsa1024" {
  algorithm = "RSA"
  rsa_bits  = 1024
}

# ecdsa_curve unset: the provider default is P224.
resource "tls_private_key" "ecdsa_default" {
  algorithm = "ECDSA"
}

resource "tls_private_key" "ecdsa_p256" {
  algorithm   = "ECDSA"
  ecdsa_curve = "P256"
}

resource "tls_private_key" "ecdsa_p384" {
  algorithm   = "ECDSA"
  ecdsa_curve = "P384"
}

resource "tls_private_key" "ed25519" {
  algorithm = "ED25519"
}

# A root CA on an ECDSA P-256 key: the critical Chrome-distrust case.
resource "tls_self_signed_cert" "root_p256" {
  private_key_pem       = tls_private_key.ecdsa_p256.private_key_pem
  is_ca_certificate     = true
  validity_period_hours = 87600
  allowed_uses          = ["cert_signing", "crl_signing"]

  subject {
    common_name = "Example Root CA"
  }
}

# A root CA on a P-384 key: quantum-vulnerable, not the P-256 rule.
resource "tls_self_signed_cert" "root_p384" {
  private_key_pem       = tls_private_key.ecdsa_p384.private_key_pem
  is_ca_certificate     = true
  validity_period_hours = 87600
  allowed_uses          = ["cert_signing", "crl_signing"]

  subject {
    common_name = "Example P-384 Root CA"
  }
}

# A leaf on a P-256 key.
resource "tls_self_signed_cert" "leaf_p256" {
  private_key_pem       = tls_private_key.ecdsa_p256.private_key_pem
  validity_period_hours = 720
  allowed_uses          = ["server_auth"]

  subject {
    common_name = "leaf.example.com"
  }
}

resource "tls_cert_request" "rsa" {
  private_key_pem = tls_private_key.rsa4096.private_key_pem

  subject {
    common_name = "csr.example.com"
  }
}

# The key is read from a file: its algorithm is not known offline.
resource "tls_cert_request" "from_file" {
  private_key_pem = file("${path.module}/key.pem")

  subject {
    common_name = "file.example.com"
  }
}

resource "tls_private_key" "from_variable" {
  algorithm = var.key_algorithm
}
