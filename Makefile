# Pristine build / validation shortcuts
#
# The SwiftPM package is the release path. `make single` keeps the historical
# one-shot swiftc build available for fast edit/run loops and the Linux image.
SWIFT ?= swiftc
PKG ?= swift
# Pin OpenSSL 3.5.x for the single-file build (and for any swift build run
# through make). Package.swift also resolves `openssl` through pkg-config.
OPENSSL_PREFIX := $(shell brew --prefix openssl@3 2>/dev/null)
ifneq ($(OPENSSL_PREFIX),)
PKG_CONFIG_PATH := $(OPENSSL_PREFIX)/lib/pkgconfig:$(PKG_CONFIG_PATH)
export PKG_CONFIG_PATH
endif
FLAGS ?= -O -parse-as-library -swift-version 6
# Module maps plus the platform library flags (Homebrew prefixes on macOS,
# system paths on Linux). Keep this in sync with Package.swift systemLibrary
# targets.
ZFLAGS = -I Sources/CZlib -I Sources/CZstd -I Sources/CLz4 -I Sources/CArgon2 -I Sources/COpenSSL \
         $(shell PKG_CONFIG_PATH=$(OPENSSL_PREFIX)/lib/pkgconfig:$$PKG_CONFIG_PATH pkg-config --cflags --libs zlib libzstd liblz4 libargon2 openssl 2>/dev/null)
CORE = $(wildcard Sources/PristineCore/*.swift)
CLI = tools/SingleFileMain.swift
BIN = .build/release/pristine
REF = ./pristine_baseline_ref
BENCH ?= B02
ARGS ?= /tmp/fib36.lisp

.PHONY: all release build single strict debug prof test package-test asym key-store-test scan scan-selftest tla z3 formal sbom dod-scan dod-selftest check bench verify fuzz fuzz-codec blackbox profile linux clean

all: release

release: $(BIN)

build: $(BIN)

$(BIN): Package.swift $(CORE) $(CLI)
	PKG_CONFIG_PATH=$(OPENSSL_PREFIX)/lib/pkgconfig:$$PKG_CONFIG_PATH $(PKG) build -c release

# Historical single-translation-unit build. Produces ./pristine so existing
# scripts that assume that path keep working.
single:
	$(SWIFT) $(FLAGS) $(ZFLAGS) $(CORE) $(CLI) -o pristine

single-lto:
	$(SWIFT) -O -lto=llvm-full -parse-as-library -swift-version 6 $(ZFLAGS) $(CORE) $(CLI) -o pristine_lto

strict:
	PKG_CONFIG_PATH=$(OPENSSL_PREFIX)/lib/pkgconfig:$$PKG_CONFIG_PATH $(PKG) build -c release -Xswiftc -strict-concurrency=complete -Xswiftc -warnings-as-errors
	$(SWIFT) -O -parse-as-library -swift-version 6 $(ZFLAGS) -strict-concurrency=complete -warnings-as-errors $(CORE) $(CLI) -o pristine_strict
	$(SWIFT) -O -parse-as-library -swift-version 6 $(ZFLAGS) -Xfrontend -warn-long-function-bodies=1000 -Xfrontend -warn-long-expression-type-checking=100 $(CORE) $(CLI) -o /tmp/pristine_diag

debug:
	$(SWIFT) -Onone -g -parse-as-library -swift-version 6 $(ZFLAGS) $(CORE) $(CLI) -o pristine_debug

prof:
	$(SWIFT) -O -g -parse-as-library -swift-version 6 $(ZFLAGS) $(CORE) $(CLI) -o pristine_prof

test: $(BIN)
	./tests/run.sh -b ./$(BIN)

package-test:
	$(PKG) test

# Environment-dependent key-store checks (isolated XDG_DATA_HOME) plus the
# gawk-driven asymmetric round-trip/tamper verification.
key-store-test: $(BIN)
	./tests/key_store.sh -b ./$(BIN)
	./tests/asymmetric/run.sh -b ./$(BIN) keystore

asym: $(BIN)
	./tests/asymmetric/run.sh -b ./$(BIN)

scan:
	./tools/scan.gawk --write

# Fixture assertions for scanner precision and the inline waiver parser.
scan-selftest:
	@LC_ALL=C gawk -f tools/scan/selftest.gawk

# Exhaustive TLC checks of the bounded TLA+ models. Requires the pinned
# tla2tools.jar described in tools/tla/README.md.
tla:
	specs/tla/run.sh
	specs/tla/run-deadlines.sh
	specs/tla/run-task-lifecycle.sh

# Bounded Z3 models (path containment; more added with the relevant packages).
z3:
	specs/z3/run.sh

# All formal checks that are cheap enough for a local gate.
formal: tla z3

# Machine-readable provenance/SBOM input for the audit package.
sbom:
	tools/audit/sbom.sh

check: test package-test asym scan dod-selftest scan-selftest

bench: $(BIN)
	BENCH_RUNS=9 ./bench/run.sh -b ./$(BIN) --label final

verify: $(BIN)
	./bench/run.sh --verify -b ./$(BIN)

fuzz: $(BIN)
	python3 tools/fuzz_diff.py -n 300 --repeat 2 -a $(REF) -b ./$(BIN)

fuzz-codec: $(BIN)
	python3 tools/fuzz_codec.py -n 300 -b ./$(BIN)

blackbox: $(BIN)
	python3 tools/blackbox.py --bin ./$(BIN)

profile: prof
	./tools/lldb_sample.sh --exe ./pristine_prof --samples 30 --interval-ms 20 \
		--warmup-ms 400 --top 25 --out reports/final/lldb_$(BENCH).txt -- $(ARGS)

# Data-oriented design crawl over the Swift sources. No build is required; the
# scanner is gawk-only and reuses tools/scan/lib.gawk.
dod-scan:
	@LC_ALL=C gawk -f tools/scan/lib.gawk -f tools/scan/dod_scan.gawk -- $$(find Sources -name '*.swift')

# Assert that every DOD rule id fires on the fixture. Exits non-zero on a miss.
dod-selftest:
	@LC_ALL=C gawk -v selftest=1 -f tools/scan/lib.gawk -f tools/scan/dod_scan.gawk

linux:
	podman build -t pristine-linux -f Dockerfile.linux .
	podman run --rm -v "$(PWD)":/src:Z -w /src pristine-linux \
		sh -lc 'swift build -c release --scratch-path /tmp/pristine-build && \
		        ./tests/run.sh -b /tmp/pristine-build/release/pristine && \
		        ./bench/run.sh --verify -b /tmp/pristine-build/release/pristine'

clean:
	$(PKG) package clean
	rm -f pristine pristine_debug pristine_prof pristine_opt* pristine_baseline2
