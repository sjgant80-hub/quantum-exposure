terraform {
  required_version = ">= 1.6"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.70"
    }
    tls = {
      source  = "hashicorp/tls"
      version = "~> 4.0"
    }
  }
}

locals {
  name = "${var.env}-bastion"
  tags = merge(var.tags, { Component = "bastion", ManagedBy = "terraform" })
}

data "aws_ami" "al2023" {
  most_recent = true
  owners      = ["amazon"]
  filter {
    name   = "name"
    values = ["al2023-ami-*-x86_64"]
  }
}

# Deploy key for the CI runner -> bastion hop. Private half goes to Secrets
# Manager below and never leaves AWS.
resource "tls_private_key" "deploy" {
  algorithm = "ED25519"
}

resource "aws_key_pair" "deploy" {
  key_name   = "${local.name}-deploy"
  public_key = tls_private_key.deploy.public_key_openssh
  tags       = local.tags
}

resource "aws_secretsmanager_secret" "deploy_key" {
  name        = "${local.name}/deploy-ssh-key"
  description = "CI deploy key for ${local.name}"
  tags        = local.tags
}

resource "aws_secretsmanager_secret_version" "deploy_key" {
  secret_id     = aws_secretsmanager_secret.deploy_key.id
  secret_string = tls_private_key.deploy.private_key_openssh
}

# Session recordings are shipped to S3; each chunk carries a MAC from this key
# so the audit team can show a recording was not edited after the fact.
resource "aws_kms_key" "session_log_mac" {
  description              = "${local.name} session-recording MAC key"
  key_usage                = "GENERATE_VERIFY_MAC"
  customer_master_key_spec = "HMAC_256"
  deletion_window_in_days  = 30
  tags                     = local.tags
}

resource "aws_kms_alias" "session_log_mac" {
  name          = "alias/${local.name}-session-mac"
  target_key_id = aws_kms_key.session_log_mac.key_id
}

resource "aws_instance" "bastion" {
  ami                         = data.aws_ami.al2023.id
  instance_type               = var.instance_type
  subnet_id                   = var.public_subnet_id
  vpc_security_group_ids      = [aws_security_group.bastion.id]
  key_name                    = aws_key_pair.deploy.key_name
  associate_public_ip_address = true

  metadata_options {
    http_tokens = "required"
  }

  root_block_device {
    volume_size = 16
    volume_type = "gp3"
  }

  tags = merge(local.tags, { Name = local.name })
}

resource "aws_security_group" "bastion" {
  name_prefix = "${local.name}-"
  vpc_id      = var.vpc_id

  ingress {
    description = "SSH from office and CI egress"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = var.allowed_cidrs
  }

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }

  tags = local.tags
}

output "bastion_public_ip" {
  value = aws_instance.bastion.public_ip
}

output "session_mac_key_arn" {
  value = aws_kms_key.session_log_mac.arn
}
