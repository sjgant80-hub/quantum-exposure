# Docs site for the platform handbook.
#
#   make serve          live preview on :1111
#   make build          static site into $(SITE_DIR)
#   make lint           markdown + snippet checks (CI runs this)
#
# The snippet check exists because readers copy commands straight out of the handbook.
# Examples must not teach tools we have retired; see handbook/security/retired-tools.md.

SITE_DIR        ?= public
CONTENT_DIR     := content
SNIPPET_DIRS    := $(CONTENT_DIR) snippets
ZOLA            ?= zola
MARKDOWNLINT    ?= npx --yes markdownlint-cli2

# names only - the lint target greps for these and fails if an example uses one
RETIRED_TOOLS   := md5sum sha1sum
RETIRED_OPENSSL := des des3 rc4 bf-cbc
RETIRED_PATTERN := \b($(subst $(eval) ,|,$(strip $(RETIRED_TOOLS))))\b|openssl +enc +-($(subst $(eval) ,|,$(strip $(RETIRED_OPENSSL))))\b

.PHONY: all serve build lint lint-markdown lint-snippets clean

all: build

serve:
	$(ZOLA) serve --interface 127.0.0.1 --port 1111

build:
	$(ZOLA) build --output-dir $(SITE_DIR) --force

lint: lint-markdown lint-snippets

lint-markdown:
	$(MARKDOWNLINT) "$(CONTENT_DIR)/**/*.md"

lint-snippets:
	@echo "checking examples for retired tools: $(RETIRED_TOOLS) / openssl enc -{$(RETIRED_OPENSSL)}"
	@if grep -rnE '$(RETIRED_PATTERN)' $(SNIPPET_DIRS) --include='*.md' --include='*.sh'; then \
		echo "error: an example above uses a retired tool; rewrite it (see retired-tools.md)"; \
		exit 1; \
	fi

clean:
	rm -rf $(SITE_DIR)
