# Fixture: Cloud KMS keys and Certificate Authority Service CAs.

resource "google_kms_crypto_key" "signer" {
  name     = "signer"
  key_ring = google_kms_key_ring.ring.id
  purpose  = "ASYMMETRIC_SIGN"
  version_template {
    algorithm = "EC_SIGN_P256_SHA256"
  }
}

resource "google_kms_crypto_key" "decrypter" {
  name     = "decrypter"
  key_ring = google_kms_key_ring.ring.id
  purpose  = "ASYMMETRIC_DECRYPT"
  version_template {
    algorithm = "RSA_DECRYPT_OAEP_3072_SHA256"
  }
}

resource "google_kms_crypto_key" "symmetric" {
  name     = "symmetric"
  key_ring = google_kms_key_ring.ring.id
}

resource "google_privateca_certificate_authority" "root" {
  pool                     = "pool"
  certificate_authority_id = "root"
  location                 = "europe-west1"
  config {
    subject_config {
      subject {
        common_name  = "root"
        organization = "example"
      }
    }
    x509_config {
      ca_options {
        is_ca = true
      }
      key_usage {
        base_key_usage {
          cert_sign = true
        }
        extended_key_usage {}
      }
    }
  }
  key_spec {
    algorithm = "EC_P256_SHA256"
  }
}

resource "google_privateca_certificate_authority" "sub" {
  pool                     = "pool"
  certificate_authority_id = "sub"
  location                 = "europe-west1"
  type                     = "SUBORDINATE"
  config {
    subject_config {
      subject {
        common_name  = "sub"
        organization = "example"
      }
    }
    x509_config {
      ca_options {
        is_ca = true
      }
      key_usage {
        base_key_usage {
          cert_sign = true
        }
        extended_key_usage {}
      }
    }
  }
  key_spec {
    algorithm = "RSA_PKCS1_4096_SHA256"
  }
}
