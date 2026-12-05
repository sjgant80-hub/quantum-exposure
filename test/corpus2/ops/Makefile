SHELL := /usr/bin/env bash
.DEFAULT_GOAL := help

TF_DIRS   := infra/terraform/bastion infra/terraform/signing
YAML_DIRS := .github k8s deploy monitoring

# Primitives we do not want creeping back into scripts and configs. Known,
# ticketed exceptions are listed (one path per line) in .crypto-allowlist.
BANNED_CRYPTO_RE := md5sum|sha1sum|des-ede3|3des|rc4|ssh-dss|hmac-md5|aes-128-cbc

.PHONY: help lint lint-shell lint-yaml lint-crypto fmt fmt-check plan

help: ## list targets
	@grep -hE '^[a-zA-Z_-]+:.*## ' $(MAKEFILE_LIST) | sort | \
	  awk 'BEGIN {FS = ":.*## "} {printf "  %-14s %s\n", $$1, $$2}'

lint: lint-shell lint-yaml lint-crypto ## run every linter

lint-shell: ## shellcheck all scripts
	shellcheck -x scripts/*/*.sh

lint-yaml: ## yamllint the YAML trees
	yamllint -s $(YAML_DIRS)

lint-crypto: ## fail on banned primitives outside the allowlist
	@echo "checking for banned primitives: $(BANNED_CRYPTO_RE)"
	@hits=$$(grep -rnE '$(BANNED_CRYPTO_RE)' scripts deploy docker vpn dns ops \
	           | grep -v -F -f .crypto-allowlist || true); \
	if [[ -n "$$hits" ]]; then \
	  echo "$$hits"; \
	  echo "banned primitive found; fix it or add a ticketed allowlist entry"; \
	  exit 1; \
	fi

fmt: ## terraform fmt
	terraform fmt -recursive infra/terraform

fmt-check: ## terraform fmt, check only
	terraform fmt -recursive -check infra/terraform

plan: ## terraform plan every module (read-only)
	@for d in $(TF_DIRS); do \
	  echo "== $$d"; \
	  terraform -chdir=$$d init -input=false -backend=true >/dev/null; \
	  terraform -chdir=$$d plan -input=false -lock=false; \
	done
