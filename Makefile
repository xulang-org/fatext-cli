XU ?= xu
XU_STDLIB_ROOT ?= $(if $(wildcard ../xu/src/runtime/core),../xu/src,$(HOME)/.xu/src)
OUT ?= build/fatext

.PHONY: build test test-offline cross-check clean

build:
	@mkdir -p build
	python3 scripts/sync_version.py
	XU_STDLIB_ROOT=$(XU_STDLIB_ROOT) $(XU) build src -o $(OUT)
	@if [ "$$(uname -s)" = "Darwin" ]; then codesign -fs - $(OUT); fi

test-offline: build
	python3 scripts/test_v4_e2e.py --offline-only

test: build
	python3 scripts/test_v4_e2e.py

cross-check:
	@mkdir -p build/cross
	XU_STDLIB_ROOT=$(XU_STDLIB_ROOT) $(XU) build --target linux-x64 src -o build/cross/fatext-linux-x64
	XU_STDLIB_ROOT=$(XU_STDLIB_ROOT) $(XU) build --target linux-arm64 src -o build/cross/fatext-linux-arm64
	XU_STDLIB_ROOT=$(XU_STDLIB_ROOT) $(XU) build --target macos-arm64 src -o build/cross/fatext-macos-arm64
	XU_STDLIB_ROOT=$(XU_STDLIB_ROOT) $(XU) build --target windows-x64 src -o build/cross/fatext-windows-x64.exe

clean:
	rm -rf build/
