# Cloud KMS signing keys for the treasury and firmware pipelines.
# Each entry below becomes one key ring member; the algorithm is fixed at
# creation and cannot be changed afterwards (create a new key and migrate).

variable "project_id" {
  type = string
}

variable "location" {
  type    = string
  default = "europe-west2"
}

locals {
  signing_keys = {
    "treasury-hot" = {
      algorithm  = "EC_SIGN_SECP256K1_SHA256"
      protection = "HSM"
      rotation   = null
    }
    "firmware-release-pq" = {
      algorithm  = "PQ_SIGN_ML_DSA_65"
      protection = "SOFTWARE"
      rotation   = null
    }
    "device-root-of-trust-pq" = {
      algorithm  = "PQ_SIGN_SLH_DSA_SHA2_128S"
      protection = "SOFTWARE"
      rotation   = null
    }
  }
}

resource "google_kms_key_ring" "signing" {
  project  = var.project_id
  name     = "signing"
  location = var.location
}

resource "google_kms_crypto_key" "signing" {
  for_each = local.signing_keys

  name     = each.key
  key_ring = google_kms_key_ring.signing.id
  purpose  = "ASYMMETRIC_SIGN"

  version_template {
    algorithm        = each.value.algorithm
    protection_level = each.value.protection
  }

  labels = {
    team    = "platform-security"
    managed = "terraform"
  }

  lifecycle {
    prevent_destroy = true
  }
}

resource "google_kms_crypto_key_iam_member" "signers" {
  for_each = local.signing_keys

  crypto_key_id = google_kms_crypto_key.signing[each.key].id
  role          = "roles/cloudkms.signerVerifier"
  member        = "serviceAccount:${each.key}-signer@${var.project_id}.iam.gserviceaccount.com"
}

output "signing_key_ids" {
  value = { for k, v in google_kms_crypto_key.signing : k => v.id }
}
