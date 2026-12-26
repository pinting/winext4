/* SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (C) 2026 Dénes Tornyi
 *
 * The names of a file. An inode says how many names it has, not where they are: they are looked for, in the
 * directories where somebody expects them first, then in all of the volume's. */
#include "e4_int.h"
#include <string.h>

/* directories that are waiting to be read */
#define QUEUE_FIRST 256
#define QUEUE_MAX (4u << 20)

struct waiting {
    uint32_t ino, parent;
};

struct search {
    const struct e4_name_search *s;
    uint32_t ino;               /* the file */
    uint32_t dir;               /* being read */
    uint32_t dotdot;            /* what it says its parent is */
    uint32_t left;              /* names not found yet */
    bool ended;                 /* by who asked */
    bool walk;                  /* directories in it are read later */
    int err;
    struct waiting *queue;
    uint32_t count, room;
};

static int push(struct search *w, uint32_t ino) {
    if (w->count == w->room) {
        uint32_t room = w->room ? w->room * 2 : QUEUE_FIRST;
        struct waiting *q = room <= QUEUE_MAX ? e4_os_alloc(room * sizeof(*q)) : NULL;

        if (!q)
            return E4_ERR_NOMEM;
        if (w->count)
            memcpy(q, w->queue, w->count * sizeof(*q));
        e4_os_free(w->queue);
        w->queue = q;
        w->room = room;
    }
    w->queue[w->count].ino = ino;
    w->queue[w->count++].parent = w->dir;
    return 0;
}

static int entry(void *ctx, const char *name, unsigned len, uint32_t ino, unsigned type, uint64_t next) {
    struct search *w = ctx;

    (void)next;
    if (len == 1 && name[0] == '.')
        return 0;
    if (len == 2 && name[0] == '.' && name[1] == '.') {
        w->dotdot = ino;
        return 0;
    }
    if (ino == w->ino) {
        w->ended = w->s->found(w->s->ctx, w->dir, name, len) != 0;
        if (w->left)
            w->left--;
        return w->ended || !w->left;
    }
    if (w->walk && (type == E4_FT_DIR || type == E4_FT_UNKNOWN))
        w->err = push(w, ino);
    return w->err != 0;
}

/* parent: where the directory was found (0: it doesn't matter) */
static int read_directory(struct e4_fs *fs, struct search *w, uint32_t ino, uint32_t parent) {
    uint32_t before = w->count;
    struct e4_inode *dir;
    int err = e4_iget(fs, ino, &dir);

    if (err)
        return err == E4_ERR_NOMEM ? err : 0;   /* (gone, or damaged: the others can be read) */
    if (!e4_is_dir(dir) || (dir->flags & E4_ENCRYPT_FL)) {
        e4_iput(dir);
        return 0;
    }
    w->dir = ino;
    w->dotdot = 0;
    e4_ilock_shared(dir);
    err = e4_dir_scan(dir, entry, w);
    e4_iunlock(dir);
    e4_iput(dir);
    if (w->err)
        return w->err;
    if (err == E4_ERR_NOMEM)
        return err;
    /* each directory is in one other: those of a damaged volume could go round in circles */
    if (parent && w->dotdot != parent)
        w->count = before;
    return 0;
}

int e4_find_names(struct e4_inode *file, const uint32_t *hints, unsigned nhints, const struct e4_name_search *s) {
    struct e4_fs *fs = file->fs;
    struct search w = { .s = s, .ino = file->ino };
    struct e4_attr a;
    int err = 0;

    e4_getattr(file, &a);
    if (e4_is_dir(file)) {
        uint32_t up;

        /* its one name is where ".." says */
        if (file->ino == E4_ROOT_INO)
            return 0;
        e4_ilock_shared(file);
        err = e4_lookup(file, "..", 2, &up, NULL);
        e4_iunlock(file);
        if (err)
            return err;
        w.left = 1;
        err = read_directory(fs, &w, up, 0);
        return err ? err : w.left ? E4_ERR_NOENT : 0;
    }
    if (!a.links)
        return E4_ERR_NOENT;
    w.left = a.links;
    for (unsigned i = 0; i < nhints && w.left && !w.ended && !err; i++) {
        bool again = !hints[i];

        for (unsigned j = 0; j < i; j++)
            again |= hints[j] == hints[i];
        if (!again)
            err = read_directory(fs, &w, hints[i], 0);
    }
    if (err || !w.left || w.ended)
        goto out;

    w.walk = true;
    w.dir = E4_ROOT_INO;
    err = push(&w, E4_ROOT_INO);
    while (!err && w.count && w.left && !w.ended) {
        struct waiting d = w.queue[--w.count];
        bool known = false;

        if (s->cancelled && s->cancelled(s->ctx)) {
            err = E4_ERR_BUSY;
            break;
        }
        /* (the names in there are found already, what else is in there isn't) */
        for (unsigned i = 0; i < nhints; i++)
            known |= hints[i] == d.ino;
        w.ino = known ? 0 : file->ino;
        err = read_directory(fs, &w, d.ino, d.parent);
    }
    if (!err && w.left == a.links && !w.ended)
        err = E4_ERR_NOENT;
out:
    e4_os_free(w.queue);
    return err;
}
