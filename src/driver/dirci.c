/* SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (C) 2026 Dénes Tornyi
 *
 * A cache of case-insensitive name hashes for each directory, with a limited size.
 *
 * By default, CreateFile on Windows is case-insensitive. The htree of a normal ext4 directory
 * uses hashes of the exact name, so when creating a new file we would have to read the whole
 * directory to find out that there's no name differing only in case.
 *
 * For directories of more than one block, this cache has a table with the 64-bit hashes of all
 * names in uppercase. It uses 16 bytes per slot from the paged pool, up to 8 MiB for each
 * volume.
 * - If the hash isn't there, the name definitely doesn't exist. This is always correct, as
 *   RtlEqualUnicodeString compares the RtlUpcaseUnicodeChar of each character, which is also
 *   what we hash.
 * - If the hash is there, we read the directory to get the name as stored, and to find out
 *   whether there are several matches.
 * - If an allocation fails, we skip or evict the directory. */

#include "winext4.h"

#define E4_CI_MAX_BYTES   (8 * 1024 * 1024)
#define E4_CI_MAX_DIRS    32
#define E4_CI_INIT_CAP    256
#define E4_CI_SLOT_EMPTY  0ULL
#define E4_CI_SLOT_TOMB   1ULL
#define E4_CI_MAX_UNITS   256

typedef struct e4_ci_slot {
    uint64_t hash;      /* 0 for empty, 1 for deleted, or otherwise the FNV-1a hash of the uppercase name */
    uint32_t count;     /* number of entries in the directory with this hash */
    uint32_t pad;
} e4_ci_slot;

typedef struct e4_ci_dir {
    LIST_ENTRY list;    /* entry in vcb->ci_dirs, most recently used first */
    uint32_t ino;
    uint32_t cap;       /* number of slots, always a power of 2 */
    uint32_t live;      /* number of slots in use, i.e. with a hash of 2 or more */
    uint32_t used;      /* as above, but including deleted ones */
    e4_ci_slot* slots;  /* allocated from the paged pool */
} e4_ci_dir;

static uint64_t ci_hash_utf16(const WCHAR* s, USHORT chars) {
    uint64_t h = 14695981039346656037ULL;
    for (USHORT i = 0; i < chars; i++) {
        WCHAR c = s[i];
        if (c >= L'a' && c <= L'z')
            c = (WCHAR)(c - (L'a' - L'A'));
        else if (c > 0x7F)
            c = RtlUpcaseUnicodeChar(c);
        h ^= (uint64_t)(uint8_t)(c & 0xFF);
        h *= 1099511628211ULL;
        h ^= (uint64_t)(uint8_t)(c >> 8);
        h *= 1099511628211ULL;
    }
    if (h < 2)
        h += 2;
    return h;
}

static SIZE_T dir_bytes(const e4_ci_dir* d) {
    return sizeof(*d) + (SIZE_T)d->cap * sizeof(e4_ci_slot);
}

static void dir_free_obj(e4_ci_dir* d) {
    if (!d)
        return;
    e4_free(d->slots);
    e4_free(d);
}

/* Called with vcb->ci_lock held exclusively. */
static void dir_remove_locked(e4_vcb* vcb, e4_ci_dir* d) {
    SIZE_T b = dir_bytes(d);
    RemoveEntryList(&d->list);
    vcb->ci_dir_count--;
    vcb->ci_bytes = vcb->ci_bytes >= b ? vcb->ci_bytes - b : 0;
    dir_free_obj(d);
}

/* Called with vcb->ci_lock held. */
static e4_ci_dir* dir_find_locked(e4_vcb* vcb, uint32_t ino) {
    for (LIST_ENTRY* le = vcb->ci_dirs.Flink; le != &vcb->ci_dirs; le = le->Flink) {
        e4_ci_dir* d = CONTAINING_RECORD(le, e4_ci_dir, list);
        if (d->ino == ino)
            return d;
    }
    return NULL;
}

/* Evicts the least recently used entries, apart from keep, until the total size plus extra is at
 * most E4_CI_MAX_BYTES and there are at most max_dirs. Called with vcb->ci_lock held
 * exclusively. */
static void evict_lru_locked(e4_vcb* vcb, e4_ci_dir* keep, SIZE_T extra, ULONG max_dirs) {
    LIST_ENTRY* le = vcb->ci_dirs.Blink;
    while (le != &vcb->ci_dirs && (vcb->ci_dir_count > max_dirs || vcb->ci_bytes + extra > E4_CI_MAX_BYTES)) {
        LIST_ENTRY* prev = le->Blink;
        e4_ci_dir* d = CONTAINING_RECORD(le, e4_ci_dir, list);
        if (d != keep)
            dir_remove_locked(vcb, d);
        le = prev;
    }
}

static bool slots_contains(const e4_ci_dir* d, uint64_t h) {
    uint32_t mask = d->cap - 1;
    uint32_t idx = (uint32_t)(h ^ (h >> 32)) & mask;
    for (;;) {
        uint64_t sh = d->slots[idx].hash;
        if (sh == h)
            return true;
        if (sh == E4_CI_SLOT_EMPTY)
            return false;
        idx = (idx + 1) & mask;
    }
}

/* Adds h to d, or increments its count. There has to be enough space. */
static void slots_insert_raw(e4_ci_dir* d, uint64_t h) {
    uint32_t mask = d->cap - 1;
    uint32_t idx = (uint32_t)(h ^ (h >> 32)) & mask;
    uint32_t tomb = UINT32_MAX;

    for (;;) {
        uint64_t sh = d->slots[idx].hash;
        if (sh == h) {
            d->slots[idx].count++;
            return;
        }
        if (sh == E4_CI_SLOT_TOMB) {
            if (tomb == UINT32_MAX)
                tomb = idx;
        } else if (sh == E4_CI_SLOT_EMPTY) {
            if (tomb != UINT32_MAX) {
                d->slots[tomb].hash = h;
                d->slots[tomb].count = 1;
            } else {
                d->slots[idx].hash = h;
                d->slots[idx].count = 1;
                d->used++;
            }
            d->live++;
            return;
        }
        idx = (idx + 1) & mask;
    }
}

/* Changes the number of slots to new_cap. Returns false if there isn't enough memory or this
 * would exceed the limit, in which case d still belongs to the caller. */
static bool dir_rehash(e4_ci_dir* d, uint32_t new_cap) {
    if ((SIZE_T)new_cap * sizeof(e4_ci_slot) + sizeof(*d) > E4_CI_MAX_BYTES)
        return false;
    e4_ci_slot* ns = e4_zalloc(PagedPool, (SIZE_T)new_cap * sizeof(e4_ci_slot));
    if (!ns)
        return false;
    uint32_t mask = new_cap - 1;
    uint32_t live = 0;
    for (uint32_t i = 0; i < d->cap; i++) {
        uint64_t h = d->slots[i].hash;
        if (h < 2)
            continue;
        uint32_t idx = (uint32_t)(h ^ (h >> 32)) & mask;
        while (ns[idx].hash != E4_CI_SLOT_EMPTY)
            idx = (idx + 1) & mask;
        ns[idx].hash = h;
        ns[idx].count = d->slots[i].count;
        live++;
    }
    e4_free(d->slots);
    d->slots = ns;
    d->cap = new_cap;
    d->live = live;
    d->used = live;
    return true;
}

/* ------------------------------------------------------------------------
 * Reading a directory to find a name, and filling the cache at the same time
 * ------------------------------------------------------------------------ */

struct ci_scan_ctx {
    PCUNICODE_STRING want;
    WCHAR* buf;             /* E4_CI_MAX_UNITS characters */
    uint32_t ino;
    unsigned type;
    unsigned matches;
    WCHAR* found;           /* E4_CI_MAX_UNITS characters */
    e4_ci_dir* build;       /* cache entry to fill, or NULL */
};

static int ci_scan_cb(void* ctx, const char* name, unsigned len, uint32_t ino, unsigned type, uint64_t next) {
    struct ci_scan_ctx* c = ctx;
    UNICODE_STRING us;
    int n;

    UNREFERENCED_PARAMETER(next);
    if ((len == 1 && name[0] == '.') || (len == 2 && name[0] == '.' && name[1] == '.'))
        return 0;
    n = e4_name_to_utf16(name, len, (uint16_t*)c->buf, E4_CI_MAX_UNITS);
    if (n <= 0) {
        if (c->build) {
            dir_free_obj(c->build);
            c->build = NULL;
        }
        return 0;
    }
    if (c->build) {
        if ((c->build->used + 1) * 2 > c->build->cap) {
            uint32_t ncap = c->build->cap * 2;
            if (!ncap || !dir_rehash(c->build, ncap)) {
                dir_free_obj(c->build);
                c->build = NULL;
            }
        }
        if (c->build)
            slots_insert_raw(c->build, ci_hash_utf16(c->buf, (USHORT)n));
    }
    if ((USHORT)(n * sizeof(WCHAR)) != c->want->Length)
        return 0;
    us.Buffer = c->buf;
    us.Length = us.MaximumLength = (USHORT)(n * sizeof(WCHAR));
    if (!RtlEqualUnicodeString(&us, c->want, TRUE))
        return 0;
    if (++c->matches == 1) {
        c->ino = ino;
        c->type = type;
        RtlCopyMemory(c->found, c->buf, us.Length);
    }
    return 0;
}

static int ci_scan(struct e4_inode* dir, PCUNICODE_STRING want, uint32_t* ino, unsigned* type, WCHAR* found,
                   e4_ci_dir** build_out) {
    struct ci_scan_ctx c;
    int err;

    RtlZeroMemory(&c, sizeof(c));
    c.want = want;
    c.found = found;
    c.build = build_out ? *build_out : NULL;
    c.buf = e4_alloc(PagedPool, E4_CI_MAX_UNITS * sizeof(WCHAR));
    if (!c.buf) {
        if (c.build) {
            dir_free_obj(c.build);
            *build_out = NULL;
        }
        return E4_ERR_NOMEM;
    }
    err = e4_dir_scan(dir, ci_scan_cb, &c);
    if (err > 0)
        err = 0; /* it's damaged, but we can still find the names that are readable */
    e4_free(c.buf);
    if (build_out) {
        if (err && c.build) {
            dir_free_obj(c.build);
            c.build = NULL;
        }
        *build_out = c.build;
    }
    if (err)
        return err;
    if (c.matches != 1)
        return E4_ERR_NOENT;
    *ino = c.ino;
    *type = c.type;
    return 0;
}

/* ------------------------------------------------------------------------
 * Public interface
 * ------------------------------------------------------------------------ */

/* Called with dir locked shared. */
int e4_ci_lookup(e4_vcb* vcb, struct e4_inode* dir, PCUNICODE_STRING want, uint32_t* ino, unsigned* type, WCHAR* found) {
    struct e4_attr a;
    uint32_t dir_ino = e4_ino(dir);
    uint64_t h;
    bool cached = false;
    bool hit = false;

    e4_getattr(dir, &a);
    /* A directory with only one block has about 150 entries at most. It's quick to read, so
     * don't use the cache. */
    if (a.size <= vcb->block_size)
        return ci_scan(dir, want, ino, type, found, NULL);

    h = ci_hash_utf16(want->Buffer, want->Length / sizeof(WCHAR));

    ExAcquireResourceSharedLite(&vcb->ci_lock, TRUE);
    e4_ci_dir* d = dir_find_locked(vcb, dir_ino);
    if (d) {
        cached = true;
        hit = slots_contains(d, h);
    }
    ExReleaseResourceLite(&vcb->ci_lock);

    if (cached) {
        if (!hit)
            return E4_ERR_NOENT;
        return ci_scan(dir, want, ino, type, found, NULL);
    }

    /* It isn't in the cache yet, so add it while reading the directory. */
    e4_ci_dir* nd = e4_zalloc(PagedPool, sizeof(*nd));
    if (nd) {
        uint64_t est = a.size / 32;
        uint32_t cap = E4_CI_INIT_CAP;
        while ((uint64_t)cap < est * 2 && (SIZE_T)cap * 2 * sizeof(e4_ci_slot) + sizeof(*nd) <= E4_CI_MAX_BYTES)
            cap *= 2;
        nd->ino = dir_ino;
        nd->cap = cap;
        nd->slots = e4_zalloc(PagedPool, (SIZE_T)cap * sizeof(e4_ci_slot));
        if (!nd->slots) {
            e4_free(nd);
            nd = NULL;
        }
    }

    int err = ci_scan(dir, want, ino, type, found, &nd);
    if (nd) {
        SIZE_T b = dir_bytes(nd);
        ExAcquireResourceExclusiveLite(&vcb->ci_lock, TRUE);
        if (dir_find_locked(vcb, dir_ino) || b > E4_CI_MAX_BYTES) {
            dir_free_obj(nd);
        } else {
            evict_lru_locked(vcb, NULL, b, E4_CI_MAX_DIRS - 1);
            if (vcb->ci_bytes + b <= E4_CI_MAX_BYTES && vcb->ci_dir_count < E4_CI_MAX_DIRS) {
                InsertHeadList(&vcb->ci_dirs, &nd->list);
                vcb->ci_dir_count++;
                vcb->ci_bytes += b;
            } else {
                dir_free_obj(nd);
            }
        }
        ExReleaseResourceLite(&vcb->ci_lock);
    }
    return err;
}

/* Called with dir locked exclusively. */
void e4_ci_cache_add(e4_vcb* vcb, uint32_t dir_ino, const WCHAR* name, USHORT chars) {
    ExAcquireResourceExclusiveLite(&vcb->ci_lock, TRUE);
    e4_ci_dir* d = dir_find_locked(vcb, dir_ino);
    if (d) {
        RemoveEntryList(&d->list);
        InsertHeadList(&vcb->ci_dirs, &d->list);

        if ((d->used + 1) * 2 > d->cap) {
            uint32_t new_cap = (d->live * 4 > d->cap) ? d->cap * 2 : d->cap;
            SIZE_T old_b = dir_bytes(d);
            SIZE_T new_b = sizeof(*d) + (SIZE_T)new_cap * sizeof(e4_ci_slot);
            if (!new_cap || new_b > E4_CI_MAX_BYTES) {
                dir_remove_locked(vcb, d);
                d = NULL;
            } else {
                SIZE_T delta = new_b > old_b ? new_b - old_b : 0;
                if (delta)
                    evict_lru_locked(vcb, d, delta, E4_CI_MAX_DIRS);
                if (vcb->ci_bytes - old_b + new_b > E4_CI_MAX_BYTES || !dir_rehash(d, new_cap)) {
                    dir_remove_locked(vcb, d);
                    d = NULL;
                } else {
                    vcb->ci_bytes = vcb->ci_bytes - old_b + new_b;
                }
            }
        }
        if (d)
            slots_insert_raw(d, ci_hash_utf16(name, chars));
    }
    ExReleaseResourceLite(&vcb->ci_lock);
}

/* Called with dir locked exclusively. */
void e4_ci_cache_del_utf8(e4_vcb* vcb, uint32_t dir_ino, const char* name, unsigned len) {
    WCHAR tmp[E4_CI_MAX_UNITS];

    ExAcquireResourceExclusiveLite(&vcb->ci_lock, TRUE);
    e4_ci_dir* d = dir_find_locked(vcb, dir_ino);
    if (d) {
        int n = e4_name_to_utf16(name, len, (uint16_t*)tmp, E4_CI_MAX_UNITS);
        if (n <= 0) {
            dir_remove_locked(vcb, d);
        } else {
            uint64_t h = ci_hash_utf16(tmp, (USHORT)n);
            uint32_t mask = d->cap - 1;
            uint32_t idx = (uint32_t)(h ^ (h >> 32)) & mask;
            for (;;) {
                uint64_t sh = d->slots[idx].hash;
                if (sh == h) {
                    if (d->slots[idx].count > 1) {
                        d->slots[idx].count--;
                    } else {
                        d->slots[idx].hash = E4_CI_SLOT_TOMB;
                        d->slots[idx].count = 0;
                        d->live--;
                    }
                    break;
                }
                if (sh == E4_CI_SLOT_EMPTY)
                    break;
                idx = (idx + 1) & mask;
            }
        }
    }
    ExReleaseResourceLite(&vcb->ci_lock);
}

void e4_ci_cache_invalidate(e4_vcb* vcb, uint32_t dir_ino) {
    ExAcquireResourceExclusiveLite(&vcb->ci_lock, TRUE);
    e4_ci_dir* d = dir_find_locked(vcb, dir_ino);
    if (d)
        dir_remove_locked(vcb, d);
    ExReleaseResourceLite(&vcb->ci_lock);
}

void e4_ci_cache_free(e4_vcb* vcb) {
    while (!IsListEmpty(&vcb->ci_dirs)) {
        e4_ci_dir* d = CONTAINING_RECORD(vcb->ci_dirs.Flink, e4_ci_dir, list);
        dir_remove_locked(vcb, d);
    }
}
