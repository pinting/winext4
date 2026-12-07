# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 Dénes Tornyi
#
# make [BUILD_TYPE=Debug]  build winext4.sys with clang for MinGW-w64 and test-sign it and
#                          winext4.inf into dist/
# make clean               remove build/ and dist/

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
	# Windows loads a test-signed driver with test signing on (bcdedit /set testsigning on)
	[ -f $(CERT).key ] || openssl req -x509 -newkey rsa:2048 -nodes -keyout $(CERT).key -out $(CERT).crt \
		-days 3650 -subj "/CN=WinExt4 Test Signing" -addext basicConstraints=critical,CA:FALSE \
		-addext keyUsage=critical,digitalSignature -addext extendedKeyUsage=codeSigning >/dev/null 2>&1
	mkdir -p dist
	rm -f dist/winext4.sys
	osslsigncode sign -certs $(CERT).crt -key $(CERT).key -n WinExt4 -h sha256 -ph \
		-in $(BUILD)/winext4.sys -out dist/winext4.sys >/dev/null
	cp src/inf/winext4.inf scripts/install.bat scripts/uninstall.bat dist/
	cd dist && sha256sum winext4.sys winext4.inf install.bat uninstall.bat

clean:
	rm -rf build dist
