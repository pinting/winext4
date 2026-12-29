/* SPDX-License-Identifier: GPL-2.0-only
 * Copyright (c) 2014 SGI. All rights reserved.
 *
 * Linux fs/unicode/utf8n.h (Olaf Weber, SGI; Gabriel Krisman Bertazi, Collabora), adapted to the
 * core by replacing the kernel headers with the definitions that it uses. */
#ifndef UTF8NORM_H
#define UTF8NORM_H

#include "e4_types.h"

typedef long long ssize_t_e4;
#define strlen __builtin_strlen
#define ssize_t ssize_t_e4

enum utf8_normalization {
    UTF8_NFDI = 0,
    UTF8_NFDICF,
    UTF8_NMAX,
};

struct utf8data {
    unsigned int maxage;
    unsigned int offset;
};

struct utf8data_table {
    const unsigned int *utf8agetab;
    int utf8agetab_size;
    const struct utf8data *utf8nfdicfdata;
    int utf8nfdicfdata_size;
    const struct utf8data *utf8nfdidata;
    int utf8nfdidata_size;
    const unsigned char *utf8data;
};

struct unicode_map {
    unsigned int version;
    const struct utf8data *ntab[UTF8_NMAX];
    const struct utf8data_table *tables;
};

#define UTF8HANGULLEAF (12)

struct utf8cursor {
    const struct unicode_map *um;
    enum utf8_normalization n;
    const char *s;
    const char *p;
    const char *ss;
    const char *sp;
    unsigned int len;
    unsigned int slen;
    short int ccc;
    short int nccc;
    unsigned char hangul[UTF8HANGULLEAF];
};

int utf8version_is_supported(const struct unicode_map *um, unsigned int version);
ssize_t utf8nlen(const struct unicode_map *um, enum utf8_normalization n, const char *s, size_t len);
int utf8ncursor(struct utf8cursor *u8c, const struct unicode_map *um, enum utf8_normalization n, const char *s,
                size_t len);
int utf8byte(struct utf8cursor *u8c);

extern const struct utf8data_table e4_utf8_data_table;

#endif
