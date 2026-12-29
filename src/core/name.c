/* SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (C) 2026 Dénes Tornyi
 *
 * Conversion of names. ext4 names are bytes, which we treat as UTF-8. The conversion doesn't
 * lose anything in either direction:
 * - Bytes that aren't valid UTF-8 become U+DC80 to U+DCFF, one for each byte.
 * - Characters that Windows doesn't allow in names (\ : * ? " < > | and 0x01-0x1F) become
 *   U+F000+c, as in Cygwin and WSL.
 * - If a name really does contain one of these U+F0xx characters, its UTF-8 bytes are escaped as
 *   U+DCxx, so that it can't be mistaken for an escaped ASCII character. */

#include "e4.h"

static bool forbidden(uint32_t c) {
    return (c >= 1 && c < 0x20) || c == '\\' || c == ':' || c == '*' || c == '?' || c == '"' || c == '<' ||
           c == '>' || c == '|';
}

/* Decodes one UTF-8 sequence. Returns its length, or 0 if it's invalid. */
static unsigned utf8_dec(const uint8_t *s, unsigned n, uint32_t *cp) {
    uint8_t c = s[0];
    if (c < 0x80) {
        *cp = c;
        return 1;
    }
    unsigned len;
    uint32_t v, min;
    if ((c & 0xE0) == 0xC0) {
        len = 2;
        v = c & 0x1F;
        min = 0x80;
    } else if ((c & 0xF0) == 0xE0) {
        len = 3;
        v = c & 0x0F;
        min = 0x800;
    } else if ((c & 0xF8) == 0xF0) {
        len = 4;
        v = c & 0x07;
        min = 0x10000;
    } else
        return 0;
    if (len > n)
        return 0;
    for (unsigned i = 1; i < len; i++) {
        if ((s[i] & 0xC0) != 0x80)
            return 0;
        v = (v << 6) | (s[i] & 0x3F);
    }
    if (v < min || v > 0x10FFFF || (v >= 0xD800 && v <= 0xDFFF))
        return 0;
    *cp = v;
    return len;
}

int e4_name_to_utf16(const char *name, unsigned len, uint16_t *out, unsigned out_len) {
    const uint8_t *s = (const uint8_t *)name;
    unsigned o = 0;

#define PUT(u)                                                                                                         \
    do {                                                                                                               \
        if (o >= out_len)                                                                                              \
            return E4_ERR_RANGE;                                                                                       \
        out[o++] = (uint16_t)(u);                                                                                      \
    } while (0)

    for (unsigned i = 0; i < len;) {
        uint32_t cp;
        unsigned n = utf8_dec(s + i, len - i, &cp);
        if (n == 0) {
            PUT(0xDC00 | s[i]);
            i++;
            continue;
        }
        if (cp >= 0xF000 && cp < 0xF080 && forbidden(cp - 0xF000)) {
            /* The name contains a real U+F0xx, so escape its bytes to get the same name back. */
            for (unsigned k = 0; k < n; k++)
                PUT(0xDC00 | s[i + k]);
        } else if (forbidden(cp)) {
            PUT(0xF000 + cp);
        } else if (cp >= 0x10000) {
            cp -= 0x10000;
            PUT(0xD800 | (cp >> 10));
            PUT(0xDC00 | (cp & 0x3FF));
        } else {
            PUT(cp);
        }
        i += n;
    }
#undef PUT
    return (int)o;
}

int e4_name_from_utf16(const uint16_t *name, unsigned len, char *out, unsigned out_len) {
    unsigned o = 0;
    if (out_len > 255)
        out_len = 255;

#define PUTB(b)                                                                                                        \
    do {                                                                                                               \
        if (o >= out_len)                                                                                              \
            return E4_ERR_NAMETOOLONG;                                                                                 \
        out[o++] = (char)(b);                                                                                          \
    } while (0)

    for (unsigned i = 0; i < len; i++) {
        uint32_t c = name[i];
        if (c >= 0xDC80 && c <= 0xDCFF) {
            PUTB(c & 0xFF);
            continue;
        }
        if (c >= 0xD800 && c <= 0xDBFF) {
            if (i + 1 >= len || name[i + 1] < 0xDC00 || name[i + 1] > 0xDFFF)
                return E4_ERR_INVAL;
            c = 0x10000 + ((c - 0xD800) << 10) + (name[i + 1] - 0xDC00);
            i++;
        } else if (c >= 0xDC00 && c <= 0xDFFF) {
            return E4_ERR_INVAL;
        } else if (c >= 0xF000 && c < 0xF080 && forbidden(c - 0xF000)) {
            c -= 0xF000;
        } else if (c == 0 || c == '/') {
            return E4_ERR_INVAL;
        }
        if (c < 0x80)
            PUTB(c);
        else if (c < 0x800) {
            PUTB(0xC0 | (c >> 6));
            PUTB(0x80 | (c & 0x3F));
        } else if (c < 0x10000) {
            PUTB(0xE0 | (c >> 12));
            PUTB(0x80 | ((c >> 6) & 0x3F));
            PUTB(0x80 | (c & 0x3F));
        } else {
            PUTB(0xF0 | (c >> 18));
            PUTB(0x80 | ((c >> 12) & 0x3F));
            PUTB(0x80 | ((c >> 6) & 0x3F));
            PUTB(0x80 | (c & 0x3F));
        }
    }
#undef PUTB
    if (o == 0 || (o == 1 && out[0] == '.') || (o == 2 && out[0] == '.' && out[1] == '.'))
        return E4_ERR_INVAL;
    return (int)o;
}

bool e4_name_allowed(const uint16_t *name, unsigned len) {
    for (unsigned i = 0; i < len; i++)
        if (forbidden(name[i]))
            return false;
    return true;
}
