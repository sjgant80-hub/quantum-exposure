# Developer tasks for booking-api. `make help` lists them.

SHELL := /bin/bash
.DEFAULT_GOAL := help

SCRIPT_DIRS := bin script lib/tasks

# Tools nobody should shell out to from our scripts or rake tasks. `make check-scripts`
# fails the build if one shows up; use the Ruby helpers in lib/ instead.
BANNED_TOOLS_RE := '(^|[^[:alnum:]_-])(md5sum|sha1sum|mcrypt|openssl[[:space:]]+(enc|des|rc4)|gpg[[:space:]]+--symmetric)([^[:alnum:]_-]|$$)'

.PHONY: help setup test lint check-scripts db-reset ci

help: ## Show this help
	@awk 'BEGIN {FS = ":.*##"} /^[a-zA-Z_-]+:.*##/ {printf "  \033[36m%-16s\033[0m %s\n", $$1, $$2}' $(MAKEFILE_LIST)

setup: ## Install gems and prepare the database
	bundle install
	bin/rails db:prepare

test: ## Run the spec suite
	bundle exec rspec

lint: ## Rubocop, with autocorrect off
	bundle exec rubocop --parallel

check-scripts: ## Fail if a script uses one of the banned tools
	@if grep -rnE $(BANNED_TOOLS_RE) $(SCRIPT_DIRS); then \
		echo "banned tool used (see BANNED_TOOLS_RE in the Makefile)"; \
		exit 1; \
	fi
	@echo "scripts ok"

db-reset: ## Drop, recreate and seed the dev database
	bin/rails db:drop db:create db:schema:load db:seed

ci: lint check-scripts test ## What CI runs
