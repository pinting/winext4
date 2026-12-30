/* SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 Dénes Tornyi
 *
 * On-disk structures of ext4 and jbd2. The layouts and constants are from Linux (fs/ext4/ext4.h,
 * ext4_extents.h, xattr.h and include/linux/jbd2.h, by Remy Card, Theodore Ts'o, Andreas Dilger,
 * Alex Tomas, Stephen C. Tweedie and the ext4 developers) and the documentation of ext4's disk
 * layout. Everything is little-endian apart from jbd2, which is big-endian. We only support
 * x86-64, so little-endian fields are read directly. */
#ifndef E4_ONDISK_H
#define E4_ONDISK_H

#include "e4_types.h"

#define E4_SUPER_MAGIC      0xEF53
#define E4_SUPER_OFFSET     1024
#define E4_MIN_BLOCK_LOG    10      /* 1 KiB */
#define E4_MAX_BLOCK_LOG    16      /* 64 KiB */
#define E4_NDIR_BLOCKS      12
#define E4_IND_BLOCK        12
#define E4_DIND_BLOCK       13
#define E4_TIND_BLOCK       14
#define E4_N_BLOCKS         15
#define E4_NAME_LEN         255
#define E4_GOOD_OLD_INODE_SIZE 128
#define E4_GOOD_OLD_FIRST_INO  11
#define E4_BAD_INO          1
#define E4_ROOT_INO         2
#define E4_LINK_MAX         65000
#define E4_BOOT_LOADER_INO  5
#define E4_RESIZE_INO       7
#define E4_JOURNAL_INO      8
#define E4_LABEL_MAX        16

/* s_state */
#define E4_VALID_FS         0x0001
#define E4_ERROR_FS         0x0002
#define E4_ORPHAN_FS        0x0004
#define E4_FC_REPLAY        0x0020

/* s_errors */
#define E4_ERRORS_CONTINUE  1
#define E4_ERRORS_RO        2
#define E4_ERRORS_PANIC     3

/* s_flags */
#define E4_FLAGS_SIGNED_HASH    0x0001
#define E4_FLAGS_UNSIGNED_HASH  0x0002
#define E4_FLAGS_TEST_FILESYS   0x0004

/* features */
#define E4_COMPAT_DIR_PREALLOC      0x0001
#define E4_COMPAT_IMAGIC_INODES     0x0002
#define E4_COMPAT_HAS_JOURNAL       0x0004
#define E4_COMPAT_EXT_ATTR          0x0008
#define E4_COMPAT_RESIZE_INODE      0x0010
#define E4_COMPAT_DIR_INDEX         0x0020
#define E4_COMPAT_LAZY_BG           0x0040
#define E4_COMPAT_EXCLUDE_BITMAP    0x0100
#define E4_COMPAT_SPARSE_SUPER2     0x0200
#define E4_COMPAT_FAST_COMMIT       0x0400
#define E4_COMPAT_STABLE_INODES     0x0800
#define E4_COMPAT_ORPHAN_FILE       0x1000

#define E4_RO_COMPAT_SPARSE_SUPER   0x0001
#define E4_RO_COMPAT_LARGE_FILE     0x0002
#define E4_RO_COMPAT_BTREE_DIR      0x0004
#define E4_RO_COMPAT_HUGE_FILE      0x0008
#define E4_RO_COMPAT_GDT_CSUM       0x0010
#define E4_RO_COMPAT_DIR_NLINK      0x0020
#define E4_RO_COMPAT_EXTRA_ISIZE    0x0040
#define E4_RO_COMPAT_HAS_SNAPSHOT   0x0080
#define E4_RO_COMPAT_QUOTA          0x0100
#define E4_RO_COMPAT_BIGALLOC       0x0200
#define E4_RO_COMPAT_METADATA_CSUM  0x0400
#define E4_RO_COMPAT_REPLICA        0x0800
#define E4_RO_COMPAT_READONLY       0x1000
#define E4_RO_COMPAT_PROJECT        0x2000
#define E4_RO_COMPAT_SHARED_BLOCKS  0x4000
#define E4_RO_COMPAT_VERITY         0x8000
#define E4_RO_COMPAT_ORPHAN_PRESENT 0x10000

#define E4_INCOMPAT_COMPRESSION     0x0001
#define E4_INCOMPAT_FILETYPE        0x0002
#define E4_INCOMPAT_RECOVER         0x0004
#define E4_INCOMPAT_JOURNAL_DEV     0x0008
#define E4_INCOMPAT_META_BG         0x0010
#define E4_INCOMPAT_EXTENTS         0x0040
#define E4_INCOMPAT_64BIT           0x0080
#define E4_INCOMPAT_MMP             0x0100
#define E4_INCOMPAT_FLEX_BG         0x0200
#define E4_INCOMPAT_EA_INODE        0x0400
#define E4_INCOMPAT_DIRDATA         0x1000
#define E4_INCOMPAT_CSUM_SEED       0x2000
#define E4_INCOMPAT_LARGEDIR        0x4000
#define E4_INCOMPAT_INLINE_DATA     0x8000
#define E4_INCOMPAT_ENCRYPT         0x10000
#define E4_INCOMPAT_CASEFOLD        0x20000

/* The features that this driver supports, like Linux's EXT4_FEATURE_*_SUPP. Unknown COMPAT
 * features are harmless by definition. */
#define E4_INCOMPAT_SUPP (E4_INCOMPAT_FILETYPE | E4_INCOMPAT_RECOVER | E4_INCOMPAT_META_BG | E4_INCOMPAT_EXTENTS | \
                          E4_INCOMPAT_64BIT | E4_INCOMPAT_FLEX_BG | E4_INCOMPAT_EA_INODE | E4_INCOMPAT_MMP | \
                          E4_INCOMPAT_INLINE_DATA | E4_INCOMPAT_ENCRYPT | E4_INCOMPAT_CASEFOLD | \
                          E4_INCOMPAT_CSUM_SEED | E4_INCOMPAT_LARGEDIR)
#define E4_RO_COMPAT_SUPP (E4_RO_COMPAT_SPARSE_SUPER | E4_RO_COMPAT_LARGE_FILE | E4_RO_COMPAT_GDT_CSUM | \
                           E4_RO_COMPAT_DIR_NLINK | E4_RO_COMPAT_EXTRA_ISIZE | E4_RO_COMPAT_BTREE_DIR | \
                           E4_RO_COMPAT_HUGE_FILE | E4_RO_COMPAT_BIGALLOC | E4_RO_COMPAT_METADATA_CSUM | \
                           E4_RO_COMPAT_QUOTA | E4_RO_COMPAT_PROJECT | E4_RO_COMPAT_VERITY | \
                           E4_RO_COMPAT_ORPHAN_PRESENT)

/* hash versions */
#define E4_HASH_LEGACY            0
#define E4_HASH_HALF_MD4          1
#define E4_HASH_TEA               2
#define E4_HASH_LEGACY_UNSIGNED   3
#define E4_HASH_HALF_MD4_UNSIGNED 4
#define E4_HASH_TEA_UNSIGNED      5
#define E4_HASH_SIPHASH           6

/* s_encoding */
#define E4_ENC_UTF8_12_1          1
#define E4_ENC_STRICT_MODE_FL     0x0001

#define E4_CRC32C_CHKSUM 1

#pragma pack(push, 1)

struct e4_super {
    uint32_t s_inodes_count;            /* 0x00 */
    uint32_t s_blocks_count_lo;
    uint32_t s_r_blocks_count_lo;
    uint32_t s_free_blocks_count_lo;
    uint32_t s_free_inodes_count;       /* 0x10 */
    uint32_t s_first_data_block;
    uint32_t s_log_block_size;
    uint32_t s_log_cluster_size;
    uint32_t s_blocks_per_group;        /* 0x20 */
    uint32_t s_clusters_per_group;
    uint32_t s_inodes_per_group;
    uint32_t s_mtime;
    uint32_t s_wtime;                   /* 0x30 */
    uint16_t s_mnt_count;
    uint16_t s_max_mnt_count;
    uint16_t s_magic;
    uint16_t s_state;
    uint16_t s_errors;
    uint16_t s_minor_rev_level;
    uint32_t s_lastcheck;               /* 0x40 */
    uint32_t s_checkinterval;
    uint32_t s_creator_os;
    uint32_t s_rev_level;
    uint16_t s_def_resuid;              /* 0x50 */
    uint16_t s_def_resgid;
    uint32_t s_first_ino;
    uint16_t s_inode_size;
    uint16_t s_block_group_nr;
    uint32_t s_feature_compat;
    uint32_t s_feature_incompat;        /* 0x60 */
    uint32_t s_feature_ro_compat;
    uint8_t  s_uuid[16];                /* 0x68 */
    char     s_volume_name[16];         /* 0x78 */
    char     s_last_mounted[64];        /* 0x88 */
    uint32_t s_algorithm_usage_bitmap;  /* 0xC8 */
    uint8_t  s_prealloc_blocks;
    uint8_t  s_prealloc_dir_blocks;
    uint16_t s_reserved_gdt_blocks;
    uint8_t  s_journal_uuid[16];        /* 0xD0 */
    uint32_t s_journal_inum;            /* 0xE0 */
    uint32_t s_journal_dev;
    uint32_t s_last_orphan;
    uint32_t s_hash_seed[4];
    uint8_t  s_def_hash_version;
    uint8_t  s_jnl_backup_type;
    uint16_t s_desc_size;
    uint32_t s_default_mount_opts;      /* 0x100 */
    uint32_t s_first_meta_bg;
    uint32_t s_mkfs_time;
    uint32_t s_jnl_blocks[17];
    uint32_t s_blocks_count_hi;         /* 0x150 */
    uint32_t s_r_blocks_count_hi;
    uint32_t s_free_blocks_count_hi;
    uint16_t s_min_extra_isize;
    uint16_t s_want_extra_isize;
    uint32_t s_flags;                   /* 0x160 */
    uint16_t s_raid_stride;
    uint16_t s_mmp_update_interval;
    uint64_t s_mmp_block;
    uint32_t s_raid_stripe_width;       /* 0x170 */
    uint8_t  s_log_groups_per_flex;
    uint8_t  s_checksum_type;
    uint8_t  s_encryption_level;
    uint8_t  s_reserved_pad;
    uint64_t s_kbytes_written;          /* 0x178 */
    uint32_t s_snapshot_inum;           /* 0x180 */
    uint32_t s_snapshot_id;
    uint64_t s_snapshot_r_blocks_count;
    uint32_t s_snapshot_list;           /* 0x190 */
    uint32_t s_error_count;
    uint32_t s_first_error_time;
    uint32_t s_first_error_ino;
    uint64_t s_first_error_block;       /* 0x1A0 */
    uint8_t  s_first_error_func[32];    /* 0x1A8 */
    uint32_t s_first_error_line;        /* 0x1C8 */
    uint32_t s_last_error_time;
    uint32_t s_last_error_ino;          /* 0x1D0 */
    uint32_t s_last_error_line;
    uint64_t s_last_error_block;
    uint8_t  s_last_error_func[32];     /* 0x1E0 */
    uint8_t  s_mount_opts[64];          /* 0x200 */
    uint32_t s_usr_quota_inum;          /* 0x240 */
    uint32_t s_grp_quota_inum;
    uint32_t s_overhead_clusters;
    uint32_t s_backup_bgs[2];
    uint8_t  s_encrypt_algos[4];
    uint8_t  s_encrypt_pw_salt[16];
    uint32_t s_lpf_ino;                 /* 0x268 */
    uint32_t s_prj_quota_inum;
    uint32_t s_checksum_seed;           /* 0x270 */
    uint8_t  s_wtime_hi;
    uint8_t  s_mtime_hi;
    uint8_t  s_mkfs_time_hi;
    uint8_t  s_lastcheck_hi;
    uint8_t  s_first_error_time_hi;
    uint8_t  s_last_error_time_hi;
    uint8_t  s_first_error_errcode;
    uint8_t  s_last_error_errcode;
    uint16_t s_encoding;                /* 0x27C */
    uint16_t s_encoding_flags;
    uint32_t s_orphan_file_inum;        /* 0x280 */
    uint16_t s_def_resuid_hi;
    uint16_t s_def_resgid_hi;
    uint32_t s_reserved[93];
    uint32_t s_checksum;                /* 0x3FC */
};

struct e4_group_desc {
    uint32_t bg_block_bitmap_lo;
    uint32_t bg_inode_bitmap_lo;
    uint32_t bg_inode_table_lo;
    uint16_t bg_free_blocks_count_lo;
    uint16_t bg_free_inodes_count_lo;
    uint16_t bg_used_dirs_count_lo;
    uint16_t bg_flags;
    uint32_t bg_exclude_bitmap_lo;
    uint16_t bg_block_bitmap_csum_lo;
    uint16_t bg_inode_bitmap_csum_lo;
    uint16_t bg_itable_unused_lo;
    uint16_t bg_checksum;
    /* only in 64-bit descriptors (s_desc_size >= 64) */
    uint32_t bg_block_bitmap_hi;
    uint32_t bg_inode_bitmap_hi;
    uint32_t bg_inode_table_hi;
    uint16_t bg_free_blocks_count_hi;
    uint16_t bg_free_inodes_count_hi;
    uint16_t bg_used_dirs_count_hi;
    uint16_t bg_itable_unused_hi;
    uint32_t bg_exclude_bitmap_hi;
    uint16_t bg_block_bitmap_csum_hi;
    uint16_t bg_inode_bitmap_csum_hi;
    uint32_t bg_reserved;
};

#define E4_DESC_SIZE_32     32
#define E4_DESC_SIZE_64     64
#define E4_MAX_DESC_SIZE    1024

/* bg_flags */
#define E4_BG_INODE_UNINIT  0x0001
#define E4_BG_BLOCK_UNINIT  0x0002
#define E4_BG_INODE_ZEROED  0x0004

struct e4_inode_raw {
    uint16_t i_mode;
    uint16_t i_uid;
    uint32_t i_size_lo;
    uint32_t i_atime;
    uint32_t i_ctime;
    uint32_t i_mtime;
    uint32_t i_dtime;
    uint16_t i_gid;
    uint16_t i_links_count;
    uint32_t i_blocks_lo;
    uint32_t i_flags;
    uint32_t i_version_lo;      /* osd1 */
    uint32_t i_block[E4_N_BLOCKS];
    uint32_t i_generation;
    uint32_t i_file_acl_lo;
    uint32_t i_size_high;
    uint32_t i_obso_faddr;
    uint16_t i_blocks_high;     /* osd2 */
    uint16_t i_file_acl_high;
    uint16_t i_uid_high;
    uint16_t i_gid_high;
    uint16_t i_checksum_lo;
    uint16_t i_reserved;
    /* Offset 128. This is the extra part of large inodes, valid up to 128 + i_extra_isize. */
    uint16_t i_extra_isize;
    uint16_t i_checksum_hi;
    uint32_t i_ctime_extra;
    uint32_t i_mtime_extra;
    uint32_t i_atime_extra;
    uint32_t i_crtime;
    uint32_t i_crtime_extra;
    uint32_t i_version_hi;
    uint32_t i_projid;
};

#define E4_INODE_FIELD_END(f) (offsetof(struct e4_inode_raw, f) + sizeof(((struct e4_inode_raw*)0)->f))
/* whether a field of a large inode lies within i_extra_isize */
#define E4_FITS_IN_INODE(extra, f) (E4_GOOD_OLD_INODE_SIZE + (extra) >= E4_INODE_FIELD_END(f))

/* i_mode */
#define E4_S_IFMT   0170000
#define E4_S_IFSOCK 0140000
#define E4_S_IFLNK  0120000
#define E4_S_IFREG  0100000
#define E4_S_IFBLK  0060000
#define E4_S_IFDIR  0040000
#define E4_S_IFCHR  0020000
#define E4_S_IFIFO  0010000
#define E4_S_ISUID  0004000
#define E4_S_ISGID  0002000
#define E4_S_ISVTX  0001000

/* i_flags */
#define E4_SECRM_FL         0x00000001
#define E4_UNRM_FL          0x00000002
#define E4_COMPR_FL         0x00000004
#define E4_SYNC_FL          0x00000008
#define E4_IMMUTABLE_FL     0x00000010
#define E4_APPEND_FL        0x00000020
#define E4_NODUMP_FL        0x00000040
#define E4_NOATIME_FL       0x00000080
#define E4_DIRTY_FL         0x00000100
#define E4_COMPRBLK_FL      0x00000200
#define E4_NOCOMPR_FL       0x00000400
#define E4_ENCRYPT_FL       0x00000800
#define E4_INDEX_FL         0x00001000
#define E4_IMAGIC_FL        0x00002000
#define E4_JOURNAL_DATA_FL  0x00004000
#define E4_NOTAIL_FL        0x00008000
#define E4_DIRSYNC_FL       0x00010000
#define E4_TOPDIR_FL        0x00020000
#define E4_HUGE_FILE_FL     0x00040000
#define E4_EXTENTS_FL       0x00080000
#define E4_VERITY_FL        0x00100000
#define E4_EA_INODE_FL      0x00200000
#define E4_DAX_FL           0x02000000
#define E4_INLINE_DATA_FL   0x10000000
#define E4_PROJINHERIT_FL   0x20000000
#define E4_CASEFOLD_FL      0x40000000

/* flags that a new inode inherits from its directory, see EXT4_FL_INHERITED in Linux */
#define E4_FL_INHERITED (E4_SECRM_FL | E4_UNRM_FL | E4_COMPR_FL | E4_SYNC_FL | E4_NODUMP_FL | E4_NOATIME_FL | \
                         E4_NOCOMPR_FL | E4_JOURNAL_DATA_FL | E4_NOTAIL_FL | E4_DIRSYNC_FL | E4_PROJINHERIT_FL | \
                         E4_CASEFOLD_FL | E4_DAX_FL)

/* extents */
#define E4_EXT_MAGIC        0xF30A
#define E4_EXT_INIT_MAX_LEN   32768u
#define E4_EXT_UNWRITTEN_MAX_LEN (E4_EXT_INIT_MAX_LEN - 1)
#define E4_EXT_MAX_DEPTH    5

struct e4_extent_header {
    uint16_t eh_magic;
    uint16_t eh_entries;
    uint16_t eh_max;
    uint16_t eh_depth;
    uint32_t eh_generation;
};

struct e4_extent {
    uint32_t ee_block;
    uint16_t ee_len;
    uint16_t ee_start_hi;
    uint32_t ee_start_lo;
};

struct e4_extent_idx {
    uint32_t ei_block;
    uint32_t ei_leaf_lo;
    uint16_t ei_leaf_hi;
    uint16_t ei_unused;
};

struct e4_extent_tail {
    uint32_t et_checksum;
};

/* directory entries */
#define E4_FT_UNKNOWN   0
#define E4_FT_REG_FILE  1
#define E4_FT_DIR       2
#define E4_FT_CHRDEV    3
#define E4_FT_BLKDEV    4
#define E4_FT_FIFO      5
#define E4_FT_SOCK      6
#define E4_FT_SYMLINK   7
#define E4_FT_MAX       8
#define E4_FT_DIR_CSUM  0xDE

struct e4_dirent {
    uint32_t inode;
    uint16_t rec_len;
    uint8_t  name_len;
    uint8_t  file_type;     /* high byte of name_len without INCOMPAT_FILETYPE */
    char     name[];        /* up to 255 bytes */
};

#define E4_DIRENT_HEADER    8
#define E4_DIR_ROUND        4
#define E4_DIR_REC_LEN(n)   (((n) + E4_DIRENT_HEADER + E4_DIR_ROUND - 1) & ~(E4_DIR_ROUND - 1))
/* directories that are both casefolded and encrypted store the hash after the name */
#define E4_DIR_REC_LEN_HASH(n) (((n) + E4_DIRENT_HEADER + 8 + E4_DIR_ROUND - 1) & ~(E4_DIR_ROUND - 1))

struct e4_dirent_tail {     /* last 12 bytes of a leaf block with metadata_csum */
    uint32_t det_reserved_zero1;
    uint16_t det_rec_len;   /* 12 */
    uint8_t  det_reserved_zero2;
    uint8_t  det_reserved_ft;   /* 0xDE */
    uint32_t det_checksum;
};

/* htree (dir_index) */
struct e4_dx_root_info {
    uint32_t reserved_zero;
    uint8_t  hash_version;
    uint8_t  info_length;   /* 8 */
    uint8_t  indirect_levels;
    uint8_t  unused_flags;
};

struct e4_dx_entry {
    uint32_t hash;
    uint32_t block;
};

struct e4_dx_countlimit {
    uint16_t limit;
    uint16_t count;
};

struct e4_dx_tail {
    uint32_t dt_reserved;
    uint32_t dt_checksum;
};

#define E4_HTREE_LEVEL_COMPAT   2
#define E4_HTREE_LEVEL          3

/* extended attributes */
#define E4_XATTR_SIZE_MAX   (1u << 24)
#define E4_XATTR_MAGIC          0xEA020000
#define E4_XATTR_ROUND          3
#define E4_XATTR_PAD(n)         (((n) + E4_XATTR_ROUND) & ~E4_XATTR_ROUND)
#define E4_XATTR_REFCOUNT_MAX   1024
#define E4_XATTR_MIN_LARGE_EA_SIZE(bs) ((bs) - 64)   /* for information only, we don't use this */

struct e4_xattr_header {    /* block header */
    uint32_t h_magic;
    uint32_t h_refcount;
    uint32_t h_blocks;      /* 1 */
    uint32_t h_hash;
    uint32_t h_checksum;
    uint32_t h_reserved[3];
};

struct e4_xattr_ibody_header {
    uint32_t h_magic;
};

struct e4_xattr_entry {
    uint8_t  e_name_len;
    uint8_t  e_name_index;
    uint16_t e_value_offs;
    uint32_t e_value_inum;  /* used with ea_inode */
    uint32_t e_value_size;
    uint32_t e_hash;
    char     e_name[];
};

#define E4_XATTR_ENTRY_SIZE(nlen) E4_XATTR_PAD(sizeof(struct e4_xattr_entry) + (nlen))

/* e_name_index */
#define E4_XATTR_INDEX_USER             1
#define E4_XATTR_INDEX_POSIX_ACL_ACCESS 2
#define E4_XATTR_INDEX_POSIX_ACL_DEFAULT 3
#define E4_XATTR_INDEX_TRUSTED          4
#define E4_XATTR_INDEX_LUSTRE           5
#define E4_XATTR_INDEX_SECURITY         6
#define E4_XATTR_INDEX_SYSTEM           7
#define E4_XATTR_INDEX_RICHACL          8
#define E4_XATTR_INDEX_ENCRYPTION       9
#define E4_XATTR_INDEX_HURD             10

/* MMP */
#define E4_MMP_MAGIC            0x004D4D50u
#define E4_MMP_SEQ_CLEAN        0xFF4D4D50u
#define E4_MMP_SEQ_FSCK         0xE24D4D50u
#define E4_MMP_SEQ_MAX          0xE24D4D4Fu

struct e4_mmp {
    uint32_t mmp_magic;
    uint32_t mmp_seq;
    uint64_t mmp_time;
    char     mmp_nodename[64];
    char     mmp_bdevname[32];
    uint16_t mmp_check_interval;
    uint16_t mmp_pad1;
    uint32_t mmp_pad2[226];
    uint32_t mmp_checksum;
};

/* orphan file */
#define E4_ORPHAN_BLOCK_MAGIC   0x0B10CA04u
#define E4_ORPHAN_FILE_MAX_BLOCKS 512

struct e4_orphan_block_tail {
    uint32_t ob_magic;
    uint32_t ob_checksum;
};

/* name of the xattr with the fscrypt context, in E4_XATTR_INDEX_ENCRYPTION */
#define E4_XATTR_FSCRYPT_NAME   "c"
/* name of the xattr with the inline data, in E4_XATTR_INDEX_SYSTEM */
#define E4_XATTR_INLINE_NAME    "data"
#define E4_MIN_INLINE_DATA_SIZE (E4_N_BLOCKS * 4)

/* ------------------------------------------------------------------------
 * jbd2 (big-endian)
 * ------------------------------------------------------------------------ */

#define JBD2_MAGIC              0xC03B3998u
#define JBD2_DESCRIPTOR_BLOCK   1
#define JBD2_COMMIT_BLOCK       2
#define JBD2_SUPERBLOCK_V1      3
#define JBD2_SUPERBLOCK_V2      4
#define JBD2_REVOKE_BLOCK       5
#define JBD2_FC_BLOCK           6

struct jbd2_header {
    uint32_t h_magic;
    uint32_t h_blocktype;
    uint32_t h_sequence;
};

#define JBD2_CRC32_CHKSUM   1
#define JBD2_MD5_CHKSUM     2
#define JBD2_SHA1_CHKSUM    3
#define JBD2_CRC32C_CHKSUM  4
#define JBD2_CHECKSUM_BYTES (32 / sizeof(uint32_t))

struct jbd2_commit_header {
    uint32_t h_magic;
    uint32_t h_blocktype;
    uint32_t h_sequence;
    uint8_t  h_chksum_type;
    uint8_t  h_chksum_size;
    uint8_t  h_padding[2];
    uint32_t h_chksum[JBD2_CHECKSUM_BYTES];
    uint64_t h_commit_sec;
    uint32_t h_commit_nsec;
};

struct jbd2_block_tag3 {    /* CSUM_V3 */
    uint32_t t_blocknr;
    uint32_t t_flags;
    uint32_t t_blocknr_high;
    uint32_t t_checksum;
};

struct jbd2_block_tag {
    uint32_t t_blocknr;
    uint16_t t_checksum;    /* CSUM_V2: lower 16 bits of the crc32c */
    uint16_t t_flags;
    uint32_t t_blocknr_high;    /* only with 64BIT */
};

struct jbd2_block_tail {
    uint32_t t_checksum;
};

struct jbd2_revoke_header {
    struct jbd2_header r_header;
    uint32_t r_count;       /* number of bytes used in the block */
};

/* t_flags */
#define JBD2_FLAG_ESCAPE        1
#define JBD2_FLAG_SAME_UUID     2
#define JBD2_FLAG_DELETED       4
#define JBD2_FLAG_LAST_TAG      8

struct jbd2_super {
    struct jbd2_header s_header;
    uint32_t s_blocksize;
    uint32_t s_maxlen;
    uint32_t s_first;
    uint32_t s_sequence;
    uint32_t s_start;
    uint32_t s_errno;
    uint32_t s_feature_compat;
    uint32_t s_feature_incompat;
    uint32_t s_feature_ro_compat;
    uint8_t  s_uuid[16];
    uint32_t s_nr_users;
    uint32_t s_dynsuper;
    uint32_t s_max_transaction;
    uint32_t s_max_trans_data;
    uint8_t  s_checksum_type;
    uint8_t  s_padding2[3];
    uint32_t s_num_fc_blks;
    uint32_t s_head;
    uint32_t s_padding[40];
    uint32_t s_checksum;
    uint8_t  s_users[16 * 48];
};

#define JBD2_FEATURE_COMPAT_CHECKSUM        0x00000001
#define JBD2_FEATURE_INCOMPAT_REVOKE        0x00000001
#define JBD2_FEATURE_INCOMPAT_64BIT         0x00000002
#define JBD2_FEATURE_INCOMPAT_ASYNC_COMMIT  0x00000004
#define JBD2_FEATURE_INCOMPAT_CSUM_V2       0x00000008
#define JBD2_FEATURE_INCOMPAT_CSUM_V3       0x00000010
#define JBD2_FEATURE_INCOMPAT_FAST_COMMIT   0x00000020
#define JBD2_KNOWN_INCOMPAT (JBD2_FEATURE_INCOMPAT_REVOKE | JBD2_FEATURE_INCOMPAT_64BIT | \
                             JBD2_FEATURE_INCOMPAT_ASYNC_COMMIT | JBD2_FEATURE_INCOMPAT_CSUM_V2 | \
                             JBD2_FEATURE_INCOMPAT_CSUM_V3 | JBD2_FEATURE_INCOMPAT_FAST_COMMIT)
#define JBD2_MIN_JOURNAL_BLOCKS 1024
#define JBD2_DEFAULT_MAX_COMMIT_AGE 5
#define JBD2_MIN_FC_BLOCKS 256

/* quota (v2 tree format, QFMT_VFS_V1) */
#define E4_QUOTA_MAGIC_USR  0xd9c01f11u
#define E4_QUOTA_MAGIC_GRP  0xd9c01927u
#define E4_QUOTA_MAGIC_PRJ  0xd9c03f14u
#define E4_QUOTA_VERSION    1
#define E4_QT_BLKSIZE_BITS  10
#define E4_QT_BLKSIZE       (1 << E4_QT_BLKSIZE_BITS)
#define E4_QT_TREEOFF       1
#define E4_QT_TREEDEPTH     4

struct e4_quota_header {
    uint32_t dqh_magic;
    uint32_t dqh_version;
};

struct e4_quota_info {
    uint32_t dqi_bgrace;
    uint32_t dqi_igrace;
    uint32_t dqi_flags;
    uint32_t dqi_blocks;
    uint32_t dqi_free_blk;
    uint32_t dqi_free_entry;
};

struct e4_quota_block_header {
    uint32_t dqdh_next_free;
    uint32_t dqdh_prev_free;
    uint16_t dqdh_entries;
    uint16_t dqdh_pad1;
    uint32_t dqdh_pad2;
};

struct e4_quota_dqblk {     /* v2r1 disk quota */
    uint32_t dqb_id;
    uint32_t dqb_pad;
    uint64_t dqb_ihardlimit;
    uint64_t dqb_isoftlimit;
    uint64_t dqb_curinodes;
    uint64_t dqb_bhardlimit;
    uint64_t dqb_bsoftlimit;
    uint64_t dqb_curspace;
    uint64_t dqb_btime;
    uint64_t dqb_itime;
};

#pragma pack(pop)

_Static_assert(sizeof(struct e4_super) == 1024, "superblock size");
_Static_assert(offsetof(struct e4_super, s_blocks_count_hi) == 0x150, "s_blocks_count_hi");
_Static_assert(offsetof(struct e4_super, s_kbytes_written) == 0x178, "s_kbytes_written");
_Static_assert(offsetof(struct e4_super, s_checksum_seed) == 0x270, "s_checksum_seed");
_Static_assert(offsetof(struct e4_super, s_encoding) == 0x27C, "s_encoding");
_Static_assert(offsetof(struct e4_super, s_orphan_file_inum) == 0x280, "s_orphan_file_inum");
_Static_assert(sizeof(struct e4_group_desc) == 64, "group descriptor size");
_Static_assert(sizeof(struct e4_inode_raw) == 160, "inode size");
_Static_assert(offsetof(struct e4_inode_raw, i_extra_isize) == 128, "i_extra_isize");
_Static_assert(sizeof(struct e4_extent) == 12, "extent size");
_Static_assert(sizeof(struct e4_extent_idx) == 12, "extent index size");
_Static_assert(sizeof(struct e4_extent_header) == 12, "extent header size");
_Static_assert(sizeof(struct e4_xattr_header) == 32, "xattr header size");
_Static_assert(sizeof(struct e4_xattr_entry) == 16, "xattr entry size");
_Static_assert(sizeof(struct e4_mmp) == 1024, "mmp size");
_Static_assert(sizeof(struct jbd2_super) == 1024, "journal superblock size");
_Static_assert(sizeof(struct e4_quota_dqblk) == 72, "dqblk size");

static inline uint32_t be32(uint32_t x) { return __builtin_bswap32(x); }
static inline uint16_t be16(uint16_t x) { return __builtin_bswap16(x); }
static inline uint64_t be64(uint64_t x) { return __builtin_bswap64(x); }

#endif
