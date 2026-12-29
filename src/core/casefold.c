/* SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 Dénes Tornyi
 *
 * Casefolding for +F directories, equivalent to Linux's utf8_casefold (fs/unicode/utf8-core.c,
 * by Gabriel Krisman Bertazi). Names are normalized to NFD with full casefolding, using Unicode
 * 12.1. This is the only encoding that ext4 defines. */

#include "e4_int.h"
#include "utf8n.h"

static struct unicode_map um_12_1;

static const struct utf8data *find_table_version(const struct utf8data *table, int n, unsigned version) {
    int i = n - 1;
    while (i >= 0 && version < table[i].maxage)
        i--;
    if (i < 0 || version > table[i].maxage)
        return NULL;
    return &table[i];
}

int e4_cf_init(struct e4_fs *fs) {
    struct unicode_map *um = &um_12_1;
    const unsigned version = (12 << 16) | (1 << 8) | 0;

    struct unicode_map m = {0};
    m.version = version;
    m.tables = &e4_utf8_data_table;
    if (!utf8version_is_supported(&m, version))
        return E4_ERR_UNSUPP;
    m.ntab[UTF8_NFDI] = find_table_version(m.tables->utf8nfdidata, m.tables->utf8nfdidata_size, version);
    m.ntab[UTF8_NFDICF] = find_table_version(m.tables->utf8nfdicfdata, m.tables->utf8nfdicfdata_size, version);
    if (!m.ntab[UTF8_NFDI] || !m.ntab[UTF8_NFDICF])
        return E4_ERR_UNSUPP;
    /* Every mount writes the same contents here before using them, so it doesn't matter if two
     * do it at the same time. */
    *um = m;
    fs->cf_table = um;
    fs->cf_strict = fs->sb.s_encoding_flags & E4_ENC_STRICT_MODE_FL;
    return 0;
}

int e4_casefold(struct e4_fs *fs, const char *name, unsigned len, char *out, unsigned out_len) {
    struct utf8cursor cur;

    if (!fs->cf_table)
        return E4_ERR_UNSUPP;
    if (utf8ncursor(&cur, fs->cf_table, UTF8_NFDICF, name, len) < 0)
        return E4_ERR_INVAL;
    for (unsigned n = 0; n < out_len; n++) {
        int c = utf8byte(&cur);
        if (c == 0)
            return (int)n;
        if (c < 0)
            return E4_ERR_INVAL;
        out[n] = (char)c;
    }
    return E4_ERR_RANGE;
}
