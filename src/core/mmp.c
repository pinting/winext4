/* SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 Dénes Tornyi
 *
 * Multiple mount protection, based on Linux fs/ext4/mmp.c by Johann Lombardi. Before a
 * read-write mount, the MMP block has to stay the same for twice the check interval. We then
 * write our own sequence number, wait again and check that nobody has overwritten it. While
 * mounted we update it at every update interval, and unmounting marks it as clean. */

#include "e4_int.h"

#define MAX_CHECK 300u /* in seconds, see EXT4_MMP_MAX_CHECK_INTERVAL */

static int mmp_read(struct e4_fs *fs, struct e4_mmp *m) {
    uint8_t *b = e4_os_alloc(fs->block_size);
    if (!b)
        return E4_ERR_NOMEM;
    int err = e4_dev_read(fs, fs->mmp_block, 1, b);
    if (!err) {
        e4_memcpy(m, b, sizeof(*m));
        if (m->mmp_magic != E4_MMP_MAGIC || (fs->csum && m->mmp_checksum != e4_csum_mmp(fs, m)))
            err = e4_corrupt(fs, "MMP block", fs->mmp_block);
    }
    e4_os_free(b);
    return err;
}

static int mmp_write(struct e4_fs *fs, struct e4_mmp *m) {
    int64_t s;
    uint32_t ns;
    e4_os_now(&s, &ns);
    m->mmp_time = (uint64_t)s;
    if (fs->csum)
        m->mmp_checksum = e4_csum_mmp(fs, m);
    uint8_t *b = e4_os_zalloc(fs->block_size);
    if (!b)
        return E4_ERR_NOMEM;
    e4_memcpy(b, m, sizeof(*m));
    int err = e4_dev_write(fs, fs->mmp_block, 1, b, 0);
    e4_os_free(b);
    return err;
}

static uint32_t new_seq(struct e4_fs *fs) {
    int64_t s;
    uint32_t ns;
    e4_os_now(&s, &ns);
    uint32_t x = (uint32_t)s * 2654435761u ^ ns ^ (fs->mmp_seq * 40503u);
    return x % E4_MMP_SEQ_MAX + 1;
}

int e4_mmp_start(struct e4_fs *fs, char *why, size_t why_len) {
    struct e4_mmp m;
    int err;

    if (!(fs->incompat & E4_INCOMPAT_MMP))
        return 0;
    fs->mmp_block = fs->sb.s_mmp_block;
    if (fs->mmp_block < fs->first_data_block || fs->mmp_block >= fs->blocks) {
        e4_snprintf(why, why_len, "the MMP block number is bad");
        fs->mmp_block = 0;
        return E4_ERR_CORRUPT;
    }
    err = mmp_read(fs, &m);
    if (err) {
        e4_snprintf(why, why_len, "can't read the MMP block");
        fs->mmp_block = 0;
        return err;
    }
    fs->mmp_interval = e4_max((uint32_t)fs->sb.s_mmp_update_interval, 5u);
    uint32_t interval = e4_max((uint32_t)m.mmp_check_interval, fs->mmp_interval);
    uint32_t wait = e4_min(interval * 2 + 1, interval + 60);
    if (m.mmp_seq == E4_MMP_SEQ_FSCK) {
        e4_snprintf(why, why_len, "e2fsck is checking the volume (MMP)");
        fs->mmp_block = 0;
        return E4_ERR_BUSY;
    }
    if (m.mmp_seq != E4_MMP_SEQ_CLEAN) {
        uint32_t seq = m.mmp_seq;
        E4_LOG("MMP: the volume wasn't released cleanly, waiting %u s for another user", wait);
        e4_os_sleep_ms(wait * 1000);
        err = mmp_read(fs, &m);
        if (!err && m.mmp_seq != seq)
            err = E4_ERR_BUSY;
        if (err) {
            e4_snprintf(why, why_len, "another system uses the volume (MMP)");
            fs->mmp_block = 0;
            return err;
        }
    }
    fs->mmp_seq = new_seq(fs);
    m.mmp_seq = fs->mmp_seq;
    m.mmp_check_interval = (uint16_t)e4_min(fs->mmp_interval * 2, MAX_CHECK);
    e4_memset(m.mmp_nodename, 0, sizeof(m.mmp_nodename));
    e4_strlcpy(m.mmp_nodename, "WinExt4", sizeof(m.mmp_nodename));
    e4_memset(m.mmp_bdevname, 0, sizeof(m.mmp_bdevname));
    e4_strlcpy(m.mmp_bdevname, "Windows", sizeof(m.mmp_bdevname));
    err = mmp_write(fs, &m);
    if (!err) {
        e4_os_sleep_ms(wait * 1000);
        struct e4_mmp c;
        err = mmp_read(fs, &c);
        if (!err && c.mmp_seq != fs->mmp_seq)
            err = E4_ERR_BUSY;
    }
    if (err) {
        e4_snprintf(why, why_len, "another system uses the volume (MMP)");
        fs->mmp_block = 0;
        return err;
    }
    fs->mmp_last_ms = e4_os_ticks_ms();
    return 0;
}

int e4_mmp_tick(struct e4_fs *fs) {
    uint64_t late = e4_os_ticks_ms() - fs->mmp_last_ms;
    if (!fs->mmp_block || late < fs->mmp_interval * 1000ull)
        return 0;
    struct e4_mmp m;
    int err = mmp_read(fs, &m);
    if (!err && m.mmp_seq != fs->mmp_seq) {
        fs->mmp_block = 0;
        return e4_write_failed(fs, E4_ERR_BUSY, "MMP: another system wrote to the volume;");
    }
    if (!err) {
        fs->mmp_seq = new_seq(fs);
        m.mmp_seq = fs->mmp_seq;
        /* As in Linux, make others wait longer if our updates are slow. */
        m.mmp_check_interval = (uint16_t)e4_min(late / 1000 * 2, (uint64_t)MAX_CHECK);
        err = mmp_write(fs, &m);
    }
    if (err)
        return e4_write_failed(fs, err, "MMP update");
    fs->mmp_last_ms = e4_os_ticks_ms();
    return 0;
}

void e4_mmp_stop(struct e4_fs *fs) {
    struct e4_mmp m;
    if (!fs->mmp_block)
        return;
    if (mmp_read(fs, &m) == 0 && m.mmp_seq == fs->mmp_seq) {
        m.mmp_seq = E4_MMP_SEQ_CLEAN;
        mmp_write(fs, &m);
    }
    fs->mmp_block = 0;
}
