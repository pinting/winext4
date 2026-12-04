/* SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (C) 2026 Dénes Tornyi
 *
 * What MinGW-w64's DDK headers lack or declare differently from the WDK. */
#ifndef WINEXT4_COMPAT_H
#define WINEXT4_COMPAT_H

/* The kernel's object types. ntoskrnl exports variables holding them (IoFileObjectType, ...);
 * MinGW-w64's DDK headers declare those dllimport *and* as POBJECT_TYPE*, so *IoFileObjectType
 * reads one level too deep (the type object's first field). These read the import slots,
 * which hold the variables' addresses (found and explained in WinLUKS). */
extern POBJECT_TYPE* __imp_IoFileObjectType;
extern POBJECT_TYPE* __imp_IoDeviceObjectType;
extern POBJECT_TYPE* __imp_PsThreadType;
#define E4_FILE_TYPE   (*__imp_IoFileObjectType)
#define E4_DEVICE_TYPE (*__imp_IoDeviceObjectType)
#define E4_THREAD_TYPE (*__imp_PsThreadType)

#endif
