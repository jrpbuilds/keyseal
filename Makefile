APP := keyseal
BIN := ./bin/$(APP)
BUILDINFO_PKG := github.com/jrpbuilds/keyseal/internal/buildinfo
VERSION ?= $(shell git describe --tags --abbrev=0 --match 'v*' 2>/dev/null || echo dev)
COMMIT ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo unknown)
DATE ?= $(shell date -u +"%Y-%m-%dT%H:%M:%SZ" 2>/dev/null || echo unknown)
LDFLAGS := -X $(BUILDINFO_PKG).Version=$(VERSION) -X $(BUILDINFO_PKG).Commit=$(COMMIT) -X $(BUILDINFO_PKG).Date=$(DATE)
GO ?= go
export GOCACHE ?= $(CURDIR)/.cache/go-build
DIST_DIR := ./dist
DIST_PLATFORMS := linux/amd64 linux/arm64 darwin/amd64 darwin/arm64
PACKAGE_ARCHES := amd64 arm64

.PHONY: build test vet test-race vulncheck fmt fmt-check check run tidy dist packages srpm

build:
	mkdir -p ./bin
	$(GO) build -ldflags "$(LDFLAGS)" -o $(BIN) ./cmd/keyseal

test:
	$(GO) test ./...

vet:
	$(GO) vet ./...

test-race:
	$(GO) test -race ./...

vulncheck:
	$(GO) run golang.org/x/vuln/cmd/govulncheck@latest ./...

fmt:
	gofmt -w cmd internal

fmt-check:
	files="$$(find cmd internal -name '*.go' -print)"; \
	test -n "$$files"; \
	test -z "$$(gofmt -l $$files)"

check: fmt-check vet test test-race vulncheck build

run:
	$(GO) run ./cmd/keyseal

tidy:
	$(GO) mod tidy

dist:
	rm -rf $(DIST_DIR)
	mkdir -p $(DIST_DIR)
	set -eu; \
	for platform in $(DIST_PLATFORMS); do \
		os=$${platform%/*}; \
		arch=$${platform#*/}; \
		archive="$(APP)_$(VERSION)_$${os}_$${arch}.tar.gz"; \
		stage="$(DIST_DIR)/$(APP)_$(VERSION)_$${os}_$${arch}"; \
		stage_name=$$(basename "$$stage"); \
		mkdir -p "$$stage"; \
		GOOS=$$os GOARCH=$$arch $(GO) build -ldflags "$(LDFLAGS)" -o "$$stage/$(APP)" ./cmd/keyseal; \
		cp README.md LICENSE "$$stage/"; \
		tar -C "$(DIST_DIR)" -czf "$(DIST_DIR)/$$archive" "$$stage_name"; \
		rm -rf "$$stage"; \
	done
	$(MAKE) packages VERSION=$(VERSION) COMMIT=$(COMMIT) DATE=$(DATE)
	cd "$(DIST_DIR)"; \
	if command -v sha256sum >/dev/null 2>&1; then \
		sha256sum ./*.tar.gz ./*.deb ./*.rpm > "$(APP)_$(VERSION)_checksums.txt"; \
	else \
		shasum -a 256 ./*.tar.gz ./*.deb ./*.rpm > "$(APP)_$(VERSION)_checksums.txt"; \
	fi

packages:
	@which nfpm > /dev/null 2>&1 || { echo "nfpm is required. See https://nfpm.goreleaser.com/install/"; exit 1; }
	mkdir -p $(DIST_DIR)
	set -eu; \
	tmpdir=$$(mktemp -d); \
	trap 'rm -rf "$$tmpdir"' EXIT; \
	for arch in $(PACKAGE_ARCHES); do \
		binary_path="$$tmpdir/$(APP)_$${arch}"; \
		config_path="$$tmpdir/nfpm_$${arch}.yaml"; \
		GOOS=linux GOARCH=$$arch $(GO) build -ldflags "$(LDFLAGS)" -o "$$binary_path" ./cmd/keyseal; \
		sed \
			-e 's|__ARCH__|'"$$arch"'|g' \
			-e 's|__VERSION__|$(VERSION)|g' \
			-e 's|__BINARY_PATH__|'"$$binary_path"'|g' \
			packaging/nfpm.yaml > "$$config_path"; \
		nfpm package --config "$$config_path" --packager deb --target "$(DIST_DIR)"; \
		nfpm package --config "$$config_path" --packager rpm --target "$(DIST_DIR)"; \
	done

# Build a source RPM from a tagged release for COPR / mock.
# DATE and SOURCE_DATE_EPOCH come from the tag commit for reproducibility.
srpm:
	@which rpmbuild > /dev/null 2>&1 || { echo "rpmbuild is required (install rpm-build)"; exit 1; }
	mkdir -p $(DIST_DIR)
	set -eu; \
	version="$(VERSION)"; \
	version="$${version#v}"; \
	tag="v$${version}"; \
	meta="$$(packaging/rpm/update-vendor.sh "$${version}" "$(DIST_DIR)")"; \
	printf '%s\n' "$$meta"; \
	srpm_date="$$(printf '%s\n' "$$meta" | sed -n 's/^DATE=//p')"; \
	srpm_commit="$$(printf '%s\n' "$$meta" | sed -n 's/^COMMIT=//p')"; \
	source_date_epoch="$$(printf '%s\n' "$$meta" | sed -n 's/^SOURCE_DATE_EPOCH=//p')"; \
	test -n "$$srpm_date"; \
	test -n "$$srpm_commit"; \
	test -n "$$source_date_epoch"; \
	tmpdir="$$(mktemp -d)"; \
	trap 'rm -rf "$$tmpdir"' EXIT; \
	mkdir -p "$$tmpdir/SPECS" "$$tmpdir/SOURCES" "$$tmpdir/SRPMS"; \
	cp "packaging/rpm/keyseal.spec" "$$tmpdir/SPECS/keyseal.spec"; \
	cp "$(DIST_DIR)/keyseal-$${version}.tar.gz" "$(DIST_DIR)/keyseal-$${version}-vendor.tar.gz" "$$tmpdir/SOURCES/"; \
	SOURCE_DATE_EPOCH="$$source_date_epoch" rpmbuild -bs \
		--define "_topdir $$tmpdir" \
		--define "dist %{nil}" \
		--define "commit $$srpm_commit" \
		--define "date $$srpm_date" \
		"$$tmpdir/SPECS/keyseal.spec"; \
	mv "$$tmpdir"/SRPMS/*.src.rpm "$(DIST_DIR)/"; \
	ls -1 "$(DIST_DIR)"/keyseal-$${version}-*.src.rpm
