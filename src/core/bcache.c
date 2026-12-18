/* SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (C) 2026 Dénes Tornyi
 *
 * The metadata block cache: blocks by 64-bit number in a hash table, referenced while in
 * use, unreferenced clean ones on an LRU list for eviction. Reading a block happens under
 * one of a few shard locks so concurrent readers of a block wait for one read; readers of
 * a block already in memory take no lock but the table's. */

#include "e4_int.h"

static inline uint32_t bhash(struct e4_bcache *bc, uint64_t blk) {
    uint64_t h = blk * 0x9E3779B97F4A7C15ull;
    return (uint32_t)(h >> 32) & bc->hash_mask;
}

static void lru_del(struct e4_buf *b) {
    if (b->lru_next) {
        b->lru_prev->lru_next = b->lru_next;
        b->lru_next->lru_prev = b->lru_prev;
        b->lru_next = b->lru_prev = NULL;
    }
}

static void lru_add_tail(struct e4_bcache *bc, struct e4_buf *b) {
    b->lru_prev = bc->lru.lru_prev;
    b->lru_next = &bc->lru;
    bc->lru.lru_prev->lru_next = b;
    bc->lru.lru_prev = b;
}

int e4_bc_init(struct e4_fs *fs, uint32_t max_buffers) {
    struct e4_bcache *bc = &fs->bc;
    uint32_t size = 1;

    while (size < max_buffers)
        size <<= 1;
    bc->hash = e4_os_zalloc(size * sizeof(*bc->hash));
    bc->lock = e4_os_mutex_new();
    if (!bc->hash || !bc->lock)
        return E4_ERR_NOMEM;
    for (int i = 0; i < E4_BC_SHARDS; i++)
        if (!(bc->shard[i] = e4_os_lock_new()))
            return E4_ERR_NOMEM;
    bc->hash_mask = size - 1;
    bc->max = max_buffers;
    bc->lru.lru_next = bc->lru.lru_prev = &bc->lru;
    return 0;
}

static void buf_free(struct e4_buf *b) {
    e4_os_free(b);
}

static void unhash(struct e4_bcache *bc, struct e4_buf *b) {
    struct e4_buf **pp = &bc->hash[bhash(bc, b->blk)];
    while (*pp && *pp != b)
        pp = &(*pp)->hnext;
    if (*pp)
        *pp = b->hnext;
    bc->count--;
}

void e4_bc_free(struct e4_fs *fs) {
    struct e4_bcache *bc = &fs->bc;

    if (bc->hash) {
        for (uint32_t i = 0; i <= bc->hash_mask; i++) {
            struct e4_buf *b = bc->hash[i];
            while (b) {
                struct e4_buf *n = b->hnext;
                if (b->refs && !(e4_buf_flags(b) & E4_BUF_PINNED))
                    E4_WARN("bcache: block %llu still referenced (%ld) at unmount", (unsigned long long)b->blk, b->refs);
                buf_free(b);
                b = n;
            }
        }
        e4_os_free(bc->hash);
        bc->hash = NULL;
    }
    for (int i = 0; i < E4_BC_SHARDS; i++)
        if (bc->shard[i]) {
            e4_os_lock_free(bc->shard[i]);
            bc->shard[i] = NULL;
        }
    if (bc->lock) {
        e4_os_mutex_free(bc->lock);
        bc->lock = NULL;
    }
}

/* evicts from the LRU head until under the limit; bc->lock held */
static void evict_locked(struct e4_bcache *bc, bool all) {
    while ((all || bc->count > bc->max) && bc->lru.lru_next != &bc->lru) {
        struct e4_buf *b = bc->lru.lru_next;
        lru_del(b);
        if (b->refs || (e4_buf_flags(b) & (E4_BUF_DIRTY | E4_BUF_PINNED)))
            continue; /* referenced again or not evictable: it'll be re-added on release */
        unhash(bc, b);
        buf_free(b);
    }
}

void e4_bc_shrink(struct e4_fs *fs, bool all) {
    e4_os_mutex_lock(fs->bc.lock);
    evict_locked(&fs->bc, all);
    e4_os_mutex_unlock(fs->bc.lock);
}

/* takes the least recently used buffer nobody uses off the cache, for reuse; bc->lock held */
static struct e4_buf *recycle(struct e4_bcache *bc) {
    for (struct e4_buf *b = bc->lru.lru_next; b != &bc->lru; b = b->lru_next) {
        if (b->refs || (e4_buf_flags(b) & (E4_BUF_DIRTY | E4_BUF_PINNED)))
            continue;
        lru_del(b);
        unhash(bc, b);
        return b;
    }
    return NULL;
}

/* finds or creates the buffer, referenced */
static int lookup(struct e4_fs *fs, uint64_t blk, struct e4_buf **out) {
    struct e4_bcache *bc = &fs->bc;
    struct e4_buf *b, *nb = NULL;

    if (blk >= fs->blocks)
        return e4_corrupt(fs, "block number beyond the end of the file system", blk);
    for (;;) {
        e4_os_mutex_lock(bc->lock);
        for (b = bc->hash[bhash(bc, blk)]; b; b = b->hnext)
            if (b->blk == blk)
                break;
        if (b) {
            if (b->refs++ == 0)
                lru_del(b);
            e4_os_mutex_unlock(bc->lock);
            if (nb)
                buf_free(nb);
            *out = b;
            return 0;
        }
        if (nb) {
            uint32_t h = bhash(bc, blk);
            nb->hnext = bc->hash[h];
            bc->hash[h] = nb;
            bc->count++;
            evict_locked(bc, false);
            e4_os_mutex_unlock(bc->lock);
            *out = nb;
            return 0;
        }
        e4_os_mutex_unlock(bc->lock);
        /* allocate buffer header + block payload together outside the lock, then look again */
        size_t hdr = (sizeof(*nb) + 15u) & ~(size_t)15u;
        nb = e4_os_alloc(hdr + fs->block_size);
        if (!nb) {
            /* no memory: a block nobody uses makes room, so that reading metadata in the
             * middle of an operation fails only when the whole cache is in use (Linux's
             * buffer allocations there don't fail) */
            e4_os_mutex_lock(bc->lock);
            nb = recycle(bc);
            e4_os_mutex_unlock(bc->lock);
            if (!nb)
                return E4_ERR_NOMEM;
        }
        e4_memset(nb, 0, sizeof(*nb));
        nb->data = (uint8_t *)nb + hdr;
        nb->blk = blk;
        nb->refs = 1;
        nb->fs = fs;
    }
}

int e4_bread(struct e4_fs *fs, uint64_t blk, struct e4_buf **out) {
    struct e4_buf *b;
    int err = lookup(fs, blk, &b);
    if (err)
        return err;
    if (!(__atomic_load_n(&b->flags, __ATOMIC_ACQUIRE) & E4_BUF_UPTODATE)) {
        e4_lock *l = fs->bc.shard[blk % E4_BC_SHARDS];
        e4_os_lock_excl(l);
        if (!(e4_buf_flags(b) & E4_BUF_UPTODATE)) {
            err = e4_dev_read(fs, blk, 1, b->data);
            if (!err)
                __atomic_or_fetch(&b->flags, E4_BUF_UPTODATE, __ATOMIC_RELEASE);
        }
        e4_os_unlock(l);
        if (err) {
            e4_brelse(b);
            return err;
        }
    }
    *out = b;
    return 0;
}

int e4_bget(struct e4_fs *fs, uint64_t blk, struct e4_buf **out) {
    struct e4_buf *b;
    int err = lookup(fs, blk, &b);
    if (err)
        return err;
    *out = b;
    return 0;
}

void e4_brelse(struct e4_buf *b) {
    struct e4_bcache *bc;

    if (!b)
        return;
    bc = &b->fs->bc;
    e4_os_mutex_lock(bc->lock);
    if (--b->refs == 0) {
        if (!(e4_buf_flags(b) & E4_BUF_UPTODATE)) {
            /* a failed read: forget it */
            unhash(bc, b);
            e4_os_mutex_unlock(bc->lock);
            buf_free(b);
            return;
        }
        if (!(e4_buf_flags(b) & (E4_BUF_PINNED | E4_BUF_DIRTY)))
            lru_add_tail(bc, b);
    }
    e4_os_mutex_unlock(bc->lock);
}

int e4_bnew(struct e4_fs *fs, uint64_t blk, struct e4_buf **out) {
    struct e4_buf *b;
    int err = lookup(fs, blk, &b);
    if (err)
        return err;
    e4_lock *l = fs->bc.shard[blk % E4_BC_SHARDS];
    e4_os_lock_excl(l);
    e4_memset(b->data, 0, fs->block_size);
    __atomic_or_fetch(&b->flags, E4_BUF_UPTODATE, __ATOMIC_RELEASE);
    e4_os_unlock(l);
    *out = b;
    return 0;
}

e4_lock *e4_bc_shard(struct e4_fs *fs, uint64_t blk) { return fs->bc.shard[blk % E4_BC_SHARDS]; }

void e4_bforget(struct e4_fs *fs, uint64_t blk, uint64_t count) {
    struct e4_bcache *bc = &fs->bc;
    e4_os_mutex_lock(bc->lock);
    if (count > bc->count) {
        /* fewer cached buffers than blocks: walk the table */
        for (uint32_t i = 0; i <= bc->hash_mask; i++) {
            struct e4_buf **pp = &bc->hash[i];
            while (*pp) {
                struct e4_buf *b = *pp;
                if (b->blk >= blk && b->blk - blk < count && !b->refs && !(e4_buf_flags(b) & (E4_BUF_DIRTY | E4_BUF_PINNED))) {
                    *pp = b->hnext;
                    bc->count--;
                    lru_del(b);
                    buf_free(b);
                    continue;
                }
                pp = &b->hnext;
            }
        }
    } else {
        for (uint64_t k = blk; k < blk + count; k++) {
            struct e4_buf **pp = &bc->hash[bhash(bc, k)];
            while (*pp && (*pp)->blk != k)
                pp = &(*pp)->hnext;
            struct e4_buf *b = *pp;
            if (b && !b->refs && !(e4_buf_flags(b) & (E4_BUF_DIRTY | E4_BUF_PINNED))) {
                *pp = b->hnext;
                bc->count--;
                lru_del(b);
                buf_free(b);
            }
        }
    }
    e4_os_mutex_unlock(bc->lock);
}

struct e4_buf *e4_bc_overlay(struct e4_fs *fs, uint64_t blk) {
    struct e4_bcache *bc = &fs->bc;
    struct e4_buf *b;

    if (!fs->overlay_count)
        return NULL;
    e4_os_mutex_lock(bc->lock);
    for (b = bc->hash[bhash(bc, blk)]; b; b = b->hnext)
        if (b->blk == blk)
            break;
    if (b && (e4_buf_flags(b) & E4_BUF_OVERLAY))
        b->refs++;
    else
        b = NULL;
    e4_os_mutex_unlock(bc->lock);
    return b;
}

/* ------------------------------------------------------------------------
 * Device access
 * ------------------------------------------------------------------------ */

int e4_dev_read(struct e4_fs *fs, uint64_t blk, uint32_t count, void *buf) {
    if (blk >= fs->blocks || count > fs->blocks - blk)
        return e4_corrupt(fs, "read beyond the end of the file system", blk);
    return e4_os_read(fs->dev, blk << fs->block_bits, buf, (size_t)count << fs->block_bits);
}

int e4_dev_write(struct e4_fs *fs, uint64_t blk, uint32_t count, const void *buf, unsigned flags) {
    if (blk >= fs->blocks || count > fs->blocks - blk)
        return e4_corrupt(fs, "write beyond the end of the file system", blk);
    if (fs->readonly)
        return E4_ERR_ROFS;
    return e4_os_write(fs->dev, blk << fs->block_bits, buf, (size_t)count << fs->block_bits, flags);
}

int e4_data_read(struct e4_fs *fs, uint64_t blk, uint32_t count, void *buf) {
    int err = e4_dev_read(fs, blk, count, buf);
    if (err || !fs->overlay_count)
        return err;
    for (uint32_t i = 0; i < count; i++) {
        struct e4_buf *b = e4_bc_overlay(fs, blk + i);
        if (b) {
            e4_memcpy((uint8_t *)buf + ((size_t)i << fs->block_bits), b->data, fs->block_size);
            e4_brelse(b);
        }
    }
    return 0;
}
