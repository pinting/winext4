/* SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 Dénes Tornyi
 *
 * Hashes for directory indexes, ported from Linux fs/ext4/hash.c (Copyright (C) 2002 by Theodore
 * Ts'o). These are the legacy hash, half-MD4 and TEA, in their signed and unsigned versions. We
 * can't calculate SipHash, used for directories that are both casefolded and encrypted, as we
 * don't have the key. These directories store the hash in each entry. */

#include "e4_int.h"

#define DELTA 0x9E3779B9

static void tea_transform(uint32_t buf[4], const uint32_t in[]) {
    uint32_t sum = 0;
    uint32_t b0 = buf[0], b1 = buf[1];
    uint32_t a = in[0], b = in[1], c = in[2], d = in[3];
    int n = 16;

    do {
        sum += DELTA;
        b0 += ((b1 << 4) + a) ^ (b1 + sum) ^ ((b1 >> 5) + b);
        b1 += ((b0 << 4) + c) ^ (b0 + sum) ^ ((b0 >> 5) + d);
    } while (--n);
    buf[0] += b0;
    buf[1] += b1;
}

static inline uint32_t rol32(uint32_t w, unsigned s) { return (w << s) | (w >> (32 - s)); }

#define F(x, y, z) ((z) ^ ((x) & ((y) ^ (z))))
#define G(x, y, z) (((x) & (y)) + (((x) ^ (y)) & (z)))
#define H(x, y, z) ((x) ^ (y) ^ (z))
#define ROUND(f, a, b, c, d, x, s) (a += f(b, c, d) + x, a = rol32(a, s))
#define K1 0
#define K2 013240474631u
#define K3 015666365641u

static uint32_t half_md4_transform(uint32_t buf[4], const uint32_t in[8]) {
    uint32_t a = buf[0], b = buf[1], c = buf[2], d = buf[3];

    ROUND(F, a, b, c, d, in[0] + K1, 3);
    ROUND(F, d, a, b, c, in[1] + K1, 7);
    ROUND(F, c, d, a, b, in[2] + K1, 11);
    ROUND(F, b, c, d, a, in[3] + K1, 19);
    ROUND(F, a, b, c, d, in[4] + K1, 3);
    ROUND(F, d, a, b, c, in[5] + K1, 7);
    ROUND(F, c, d, a, b, in[6] + K1, 11);
    ROUND(F, b, c, d, a, in[7] + K1, 19);

    ROUND(G, a, b, c, d, in[1] + K2, 3);
    ROUND(G, d, a, b, c, in[3] + K2, 5);
    ROUND(G, c, d, a, b, in[5] + K2, 9);
    ROUND(G, b, c, d, a, in[7] + K2, 13);
    ROUND(G, a, b, c, d, in[0] + K2, 3);
    ROUND(G, d, a, b, c, in[2] + K2, 5);
    ROUND(G, c, d, a, b, in[4] + K2, 9);
    ROUND(G, b, c, d, a, in[6] + K2, 13);

    ROUND(H, a, b, c, d, in[3] + K3, 3);
    ROUND(H, d, a, b, c, in[7] + K3, 9);
    ROUND(H, c, d, a, b, in[2] + K3, 11);
    ROUND(H, b, c, d, a, in[6] + K3, 15);
    ROUND(H, a, b, c, d, in[1] + K3, 3);
    ROUND(H, d, a, b, c, in[5] + K3, 9);
    ROUND(H, c, d, a, b, in[0] + K3, 11);
    ROUND(H, b, c, d, a, in[4] + K3, 15);

    buf[0] += a;
    buf[1] += b;
    buf[2] += c;
    buf[3] += d;
    return buf[1];
}

#undef ROUND
#undef F
#undef G
#undef H

static uint32_t dx_hack_hash(const char *name, unsigned len, bool sign) {
    uint32_t hash, hash0 = 0x12a3fe2d, hash1 = 0x37abe8f9;
    const uint8_t *p = (const uint8_t *)name;

    while (len--) {
        int c = sign ? (int)(int8_t)*p++ : (int)*p++;
        hash = hash1 + (hash0 ^ (uint32_t)(c * 7152373));
        if (hash & 0x80000000)
            hash -= 0x7fffffff;
        hash1 = hash0;
        hash0 = hash;
    }
    return hash0 << 1;
}

static void str2hashbuf(const char *msg, int len, uint32_t *buf, int num, bool sign) {
    uint32_t pad, val;
    const uint8_t *u = (const uint8_t *)msg;
    const int8_t *s = (const int8_t *)msg;
    int i;

    pad = (uint32_t)len | ((uint32_t)len << 8);
    pad |= pad << 16;
    if (len > num * 4)
        len = num * 4;
    while (len >= 4) {
        if (sign)
            val = ((uint32_t)s[0] << 24) + ((uint32_t)s[1] << 16) + ((uint32_t)s[2] << 8) + (uint32_t)s[3];
        else
            val = ((uint32_t)u[0] << 24) | ((uint32_t)u[1] << 16) | ((uint32_t)u[2] << 8) | u[3];
        *buf++ = val;
        u += 4;
        s += 4;
        len -= 4;
        num--;
    }
    val = pad;
    for (i = 0; i < len; i++)
        val = (sign ? (uint32_t)s[i] : (uint32_t)u[i]) + (val << 8);
    if (--num >= 0)
        *buf++ = val;
    while (--num >= 0)
        *buf++ = pad;
}

int e4_dirhash_raw(int version, const uint32_t *seed, const char *name, unsigned len, uint32_t *hash_out,
                   uint32_t *minor_out) {
    uint32_t hash, minor = 0, in[8], buf[4];
    const char *p;
    int l = (int)len;
    bool sign;

    buf[0] = 0x67452301;
    buf[1] = 0xefcdab89;
    buf[2] = 0x98badcfe;
    buf[3] = 0x10325476;
    if (seed && (seed[0] | seed[1] | seed[2] | seed[3]))
        e4_memcpy(buf, seed, sizeof(buf));

    switch (version) {
    case E4_HASH_LEGACY_UNSIGNED:
        hash = dx_hack_hash(name, len, false);
        break;
    case E4_HASH_LEGACY:
        hash = dx_hack_hash(name, len, true);
        break;
    case E4_HASH_HALF_MD4_UNSIGNED:
    case E4_HASH_HALF_MD4:
        sign = version == E4_HASH_HALF_MD4;
        for (p = name; l > 0; l -= 32, p += 32) {
            str2hashbuf(p, l, in, 8, sign);
            half_md4_transform(buf, in);
        }
        minor = buf[2];
        hash = buf[1];
        break;
    case E4_HASH_TEA_UNSIGNED:
    case E4_HASH_TEA:
        sign = version == E4_HASH_TEA;
        for (p = name; l > 0; l -= 16, p += 16) {
            str2hashbuf(p, l, in, 4, sign);
            tea_transform(buf, in);
        }
        hash = buf[0];
        minor = buf[1];
        break;
    default:
        return E4_ERR_UNSUPP;
    }
    hash &= ~1u;
    if (hash == (0x7fffffffu << 1))
        hash = (0x7fffffffu - 1) << 1;
    *hash_out = hash;
    *minor_out = minor;
    return 0;
}

int e4_dirhash(struct e4_fs *fs, struct e4_inode *dir, int version, const char *name, unsigned len,
               struct e4_dx_hash *out) {
    out->version = version;
    if (len && fs->cf_table && (dir->flags & E4_CASEFOLD_FL) && !(dir->flags & E4_ENCRYPT_FL)) {
        char *buf = e4_os_alloc(4096);
        if (!buf)
            return E4_ERR_NOMEM;
        int flen = e4_casefold(fs, name, len, buf, 4096);
        int err = flen >= 0 ? e4_dirhash_raw(version, fs->hash_seed, buf, (unsigned)flen, &out->hash, &out->minor)
                            : e4_dirhash_raw(version, fs->hash_seed, name, len, &out->hash, &out->minor);
        e4_os_free(buf);
        return err;
    }
    return e4_dirhash_raw(version, fs->hash_seed, name, len, &out->hash, &out->minor);
}
