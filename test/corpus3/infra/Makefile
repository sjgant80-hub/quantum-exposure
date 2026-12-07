VERSION ?= 2.7.1
DIST    := dist

.PHONY: all verify clean

all: verify
	@echo "ok"

# fetched vendor blobs are checked against the manifests we committed
verify: $(DIST)/vendor.tar.gz
	cd $(DIST) && sha256sum -c ../manifests/SHA256SUMS
	cd $(DIST) && md5sum -c ../manifests/legacy-assets.md5

$(DIST)/vendor.tar.gz:
	mkdir -p $(DIST)
	curl -fsSL -o $@ https://mirror.example.net/vendor/vendor-$(VERSION).tar.gz

clean:
	rm -rf $(DIST)
