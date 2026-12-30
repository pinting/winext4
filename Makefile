# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 Dénes Tornyi
#
#   make          Build and test-sign winext4.sys and mkext4.exe into dist/ (BUILD_TYPE=Debug)
#
#   make clean    Remove build/ and dist/

SHELL := bash
.SHELLFLAGS := -euo pipefail -c
.ONESHELL:
.SILENT:

BUILD_TYPE ?= Release
BUILD := build/$(BUILD_TYPE)
CERT := build/test-signing

.PHONY: all clean

all:
	cmake -G Ninja -S src -B $(BUILD) -DCMAKE_BUILD_TYPE=$(BUILD_TYPE) \
		-DCMAKE_TOOLCHAIN_FILE=$(CURDIR)/src/cmake/clang-mingw64.cmake >/dev/null
	cmake --build $(BUILD)
	# Windows only loads a test-signed driver if test signing is enabled (bcdedit /set testsigning
	# on).
	[ -f $(CERT).key ] || openssl req -x509 -newkey rsa:2048 -nodes -keyout $(CERT).key -out $(CERT).crt \
		-days 3650 -subj "/CN=WinExt4 Test Signing" -addext basicConstraints=critical,CA:FALSE \
		-addext keyUsage=critical,digitalSignature -addext extendedKeyUsage=codeSigning >/dev/null 2>&1
	mkdir -p dist
	for f in winext4.sys mkext4.exe; do
		rm -f dist/$$f
		osslsigncode sign -certs $(CERT).crt -key $(CERT).key -n WinExt4 -h sha256 -ph \
			-in $(BUILD)/$$f -out dist/$$f >/dev/null
	done
	cp src/inf/winext4.inf scripts/install.bat scripts/uninstall.bat dist/
	cd dist && sha256sum winext4.sys winext4.inf mkext4.exe install.bat uninstall.bat

clean:
	rm -rf build dist
