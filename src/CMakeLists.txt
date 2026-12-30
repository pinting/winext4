# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 Dénes Tornyi

cmake_minimum_required(VERSION 3.16)

project(winext4 VERSION 0.1.0 LANGUAGES C RC)

if(NOT CMAKE_C_COMPILER_ID MATCHES "Clang" OR NOT MINGW)
    message(FATAL_ERROR "WinExt4 is built with clang for MinGW-w64 (see the Makefile)")
endif()

set(CMAKE_C_STANDARD 11)

# --------------------------------------
# The ext4 core. This is portable, and the unit tests and fuzzers in volume-drivers also build it on
# the host.

set(CORE_SRC
    core/crc.c core/csum.c core/util.c core/bcache.c core/super.c core/inode.c core/extents.c
    core/indirect.c core/map.c core/xattr.c core/hash.c core/dir.c core/links.c core/htree.c core/casefold.c
    core/utf8norm.c core/utf8data.c core/journal.c core/name.c core/tx.c core/alloc.c core/inodew.c
    core/dirw.c core/namei.c core/orphan.c core/mmp.c core/quota.c)

# --------------------------------------
# winext4.sys

configure_file(driver/winext4.rc.in ${CMAKE_CURRENT_BINARY_DIR}/winext4.rc @ONLY)

add_library(winext4 SHARED
    ${CORE_SRC}
    driver/init.c
    driver/log.c
    driver/os_kernel.c
    driver/provider.c
    driver/mount.c
    driver/power.c
    driver/fsd.c
    driver/fcb.c
    driver/attrib.c
    driver/objectid.c
    driver/dirci.c
    driver/create.c
    driver/cleanup.c
    driver/read.c
    driver/write.c
    driver/fileinfo.c
    driver/setinfo.c
    driver/stream.c driver/links.c driver/names.c
    driver/dirctl.c
    driver/volinfo.c
    driver/fsctl.c
    driver/oplock.c
    driver/reparse.c
    driver/ea.c
    driver/security.c
    driver/fastio.c
    ${CMAKE_CURRENT_BINARY_DIR}/winext4.rc)

set_target_properties(winext4 PROPERTIES PREFIX "" SUFFIX ".sys")

# imports that are missing from MinGW's ntoskrnl import library
add_custom_command(OUTPUT ${CMAKE_CURRENT_BINARY_DIR}/libntoskrnl_extra.a
    COMMAND x86_64-w64-mingw32-dlltool -d ${CMAKE_CURRENT_SOURCE_DIR}/driver/ntoskrnl_extra.def
            -l ${CMAKE_CURRENT_BINARY_DIR}/libntoskrnl_extra.a
    DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/driver/ntoskrnl_extra.def)
add_custom_target(ntoskrnl_extra DEPENDS ${CMAKE_CURRENT_BINARY_DIR}/libntoskrnl_extra.a)
add_dependencies(winext4 ntoskrnl_extra)
target_include_directories(winext4 PRIVATE core driver include ${CMAKE_SYSROOT}/include/ddk)
target_compile_definitions(winext4 PRIVATE _KERNEL_MODE NTDDI_VERSION=0x0A000000 _WIN32_WINNT=0x0A00
    WINEXT4_VERSION="${PROJECT_VERSION}" E4_KERNEL
    # wdm.h defines these again as static inline functions, for which clang then emits global
    # symbols
    __INTRINSIC_DEFINED_InterlockedBitTestAndSet __INTRINSIC_DEFINED_InterlockedBitTestAndReset)
# -fms-extensions is for __try, __except and __finally. -mllvm -trap-unreachable prevents an
# __except label following a noreturn call from ending up in the range of the enclosing __finally.
# -fasync-exceptions makes sure that faults from any instruction in a __try body are caught.
target_compile_options(winext4 PRIVATE -fgnu89-inline -fms-extensions -mllvm -trap-unreachable -Xclang -fasync-exceptions
    -Wall -Wextra -Werror=implicit-function-declaration -Werror=incompatible-pointer-types
    -Werror=int-conversion -Werror=return-type
    -Wno-unused-parameter -Wno-missing-field-initializers -Wno-pragma-pack -Wno-microsoft-anon-tag
    -Wno-unknown-pragmas -Wno-ignored-attributes
    -fno-builtin -ffreestanding -fno-stack-protector -mno-red-zone -fno-strict-aliasing)
if(CMAKE_BUILD_TYPE STREQUAL "Debug")
    target_compile_definitions(winext4 PRIVATE _DEBUG E4_DEBUG)
endif()
target_link_libraries(winext4 ${CMAKE_CURRENT_BINARY_DIR}/libntoskrnl_extra.a ntoskrnl hal gcc)
target_link_options(winext4 PRIVATE -nostdlib -Wl,--subsystem,native -Wl,--entry,DriverEntry
    -Wl,--file-alignment,0x1000 -Wl,--section-alignment,0x1000 -Wl,--exclude-all-symbols
    -Wl,--dynamicbase -Wl,--nxcompat -Wl,--image-base,0x140000000)

# --------------------------------------
# mkext4.exe. A normal program doesn't need clang, which doesn't always find the startup code of MinGW.
# So this is built with MinGW's GCC.

set(MINGW_GCC x86_64-w64-mingw32-gcc CACHE STRING "GCC for programs, with any flags that it needs")
set(MKEXT4_SRC format/mkext4.c format/format.c format/target.c core/crc.c)
file(GLOB MKEXT4_HEADERS CONFIGURE_DEPENDS format/*.h core/ondisk.h core/e4_crc.h core/e4_types.h include/*.h)

add_custom_command(OUTPUT ${CMAKE_CURRENT_BINARY_DIR}/mkext4.exe
    COMMAND ${CMAKE_RC_COMPILER} -O coff format/mkext4.rc ${CMAKE_CURRENT_BINARY_DIR}/mkext4.res
    COMMAND ${MINGW_GCC} -O2 -Wall -Wextra -Wno-unused-parameter -municode -static -s
            -DUNICODE -D_UNICODE -D_WIN32_WINNT=0x0A00 -DWINVER=0x0A00
            -o ${CMAKE_CURRENT_BINARY_DIR}/mkext4.exe ${MKEXT4_SRC} ${CMAKE_CURRENT_BINARY_DIR}/mkext4.res -lbcrypt
    DEPENDS ${MKEXT4_SRC} ${MKEXT4_HEADERS} format/mkext4.rc format/mkext4.manifest
    WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR} VERBATIM)
add_custom_target(mkext4 ALL DEPENDS ${CMAKE_CURRENT_BINARY_DIR}/mkext4.exe)
