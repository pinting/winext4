/* SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 Dénes Tornyi
 *
 * Quota usage accounting (placeholder until the v2 tree writer lands: volumes with the
 * quota feature mount read-only). */

#include "e4_int.h"

int e4_quota_init(struct e4_fs *fs, char *why, size_t why_len) {
    if (fs->ro_compat & E4_RO_COMPAT_QUOTA) {
        e4_snprintf(why, why_len, "quota accounting isn't supported yet");
        return E4_ERR_UNSUPP;
    }
    return 0;
}

void e4_quota_free(struct e4_fs *fs) { (void)fs; }

void e4_quota_charge(struct e4_inode *in, int64_t bytes, int64_t inodes) {
    (void)in;
    (void)bytes;
    (void)inodes;
}

void e4_quota_transfer(struct e4_inode *in, uint32_t uid, uint32_t gid, uint32_t projid) {
    (void)in;
    (void)uid;
    (void)gid;
    (void)projid;
}

int e4_quota_sync(struct e4_tx *h) {
    (void)h;
    return 0;
}
