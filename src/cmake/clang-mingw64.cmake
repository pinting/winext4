# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 Dénes Tornyi
#
# Clang targeting MinGW-w64 (x86-64), with MinGW-w64's headers, import libraries and linker.
# Clang, unlike GCC, compiles structured exception handling (__try/__except/__finally),
# which a file system driver needs (see GOAL.md §2).

set(CMAKE_SYSTEM_NAME Windows)
set(CMAKE_SYSTEM_PROCESSOR x86_64)

set(MINGW_TRIPLE x86_64-w64-mingw32)
set(CMAKE_SYSROOT /usr/${MINGW_TRIPLE})

set(CMAKE_C_COMPILER clang)
set(CMAKE_C_COMPILER_TARGET x86_64-w64-windows-gnu)
set(CMAKE_RC_COMPILER ${MINGW_TRIPLE}-windres)
set(CMAKE_EXE_LINKER_FLAGS_INIT "--ld-path=/usr/bin/${MINGW_TRIPLE}-ld")
set(CMAKE_SHARED_LINKER_FLAGS_INIT "--ld-path=/usr/bin/${MINGW_TRIPLE}-ld")

set(CMAKE_FIND_ROOT_PATH ${CMAKE_SYSROOT})
set(CMAKE_FIND_ROOT_PATH_MODE_PROGRAM NEVER)
set(CMAKE_FIND_ROOT_PATH_MODE_LIBRARY ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_INCLUDE ONLY)

# The driver links without a C library (-nostdlib); only libgcc's helpers, from MinGW's GCC.
set(CMAKE_TRY_COMPILE_TARGET_TYPE STATIC_LIBRARY)
execute_process(COMMAND ${MINGW_TRIPLE}-gcc -print-libgcc-file-name OUTPUT_VARIABLE MINGW_LIBGCC OUTPUT_STRIP_TRAILING_WHITESPACE)
get_filename_component(MINGW_LIBGCC_DIR "${MINGW_LIBGCC}" DIRECTORY)
link_directories(${MINGW_LIBGCC_DIR})
set(CMAKE_C_STANDARD_LIBRARIES "" CACHE STRING "" FORCE)
