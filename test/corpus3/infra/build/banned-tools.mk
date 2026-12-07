# Tools that must not appear in our scripts (audit item 14).
BANNED_TOOLS := md5sum sha1sum rc4-tool des-crypt telnet rsh

lint-scripts:
	@for t in $(BANNED_TOOLS); do \
	  if grep -rn --include='*.sh' -w "$$t" scripts/; then \
	    echo "banned tool: $$t"; exit 1; \
	  fi; \
	done
