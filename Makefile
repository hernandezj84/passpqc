# Local testing. Needs Node 20 or later; there is nothing to install.
PORT ?= 8321
REAL_PORT ?= 8322
VECTORS := tests/vectors/ml-kem-768.json

.DEFAULT_GOAL := help
.PHONY: help run real test verify build check

help: ## Show this help
	@awk -F ':.*## ' '/^[a-z]+:.*## /{printf "  make %-8s %s\n", $$1, $$2}' $(MAKEFILE_LIST)

run: ## Run in test mode: a PIN replaces Face ID, separate database, sample data in Settings
	PORT=$(PORT) node tools/dev-server.mjs

real: build ## Run the published code with real passkeys (Touch ID) and the service worker
	PORT=$(REAL_PORT) node tools/dev-server.mjs --real

test: $(VECTORS) ## Run the automated tests
	node --test tests/*.test.js

verify: ## Check the vendored libraries against their recorded SHA-256 checksums
	@awk -F ' *[|] *' '/[.]js [|]/{print $$4 "  vendor/" $$2}' vendor/CHECKSUMS.md | shasum -a 256 -c -

build: ## Refresh the file list and VERSION in sw.js (run it before every deploy)
	node tools/build-sw.mjs

check: build verify test ## Everything to run before a deploy

# Created only when missing.
$(VECTORS):
	node tools/fetch-vectors.mjs
