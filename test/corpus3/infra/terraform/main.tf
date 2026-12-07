terraform {
  required_providers {
    tls = { source = "hashicorp/tls", version = "~> 4.0" }
    aws = { source = "hashicorp/aws", version = "~> 5.0" }
  }
}

variable "env" {
  type    = string
  default = "staging"
}

resource "tls_private_key" "bastion" {
  algorithm = "RSA"
  rsa_bits  = 4096
}

resource "tls_self_signed_cert" "bastion" {
  private_key_pem = tls_private_key.bastion.private_key_pem

  subject {
    common_name  = "bastion.${var.env}.test"
    organization = "Tallow Hill Systems"
  }

  validity_period_hours = 8760
  allowed_uses          = ["key_encipherment", "digital_signature", "server_auth"]
}

resource "aws_kms_key" "manifest_signing" {
  description              = "signs deployment manifests (${var.env})"
  key_usage                = "SIGN_VERIFY"
  customer_master_key_spec = "ECC_NIST_P384"
  deletion_window_in_days  = 14
}
