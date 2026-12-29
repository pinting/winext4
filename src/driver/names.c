/* SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (C) 2026 Dénes Tornyi
 *
 * Deleting names. What gets deleted is one of a file's names, rather than the file. Anybody who
 * has it open by another name isn't affected and can delete that as well, and the file can still
 * be opened by it. So we record this in all handles that use the name, and delete it when the
 * last of these is closed. A handle opened by ID doesn't have a name. But as on NTFS the last
 * name of a file stays while there is such a handle, by passing the deletion on to it. To change
 * anything here, the file's main has to be held exclusively. */

#include "winext4.h"

/* if a handle opened by ID has a name, it's just one that was found by links.c */
static bool has_name(const e4_ccb* c, uint32_t parent, const char* name, unsigned len) {
    return (!c->by_id || c->name_going) && c->parent == parent && c->name8_len == len &&
           RtlEqualMemory(c->name8, name, len);
}

/* Whether the file has no names other than the one being deleted. */
static bool is_last_name(const e4_fcb* file) { return file->is_dir || file->attr.links <= 1; }

/* Updates all handles with the same name as ccb. */
static void note(e4_fcb* file, const e4_ccb* ccb, bool going, bool gone) {
    e4_vcb* vcb = file->vcb;
    bool was = false;

    ExAcquireResourceExclusiveLite(&vcb->resource, TRUE);
    for (LIST_ENTRY* le = file->ccbs.Flink; le != &file->ccbs; le = le->Flink) {
        e4_ccb* c = CONTAINING_RECORD(le, e4_ccb, of_file);

        if (has_name(c, ccb->parent, ccb->name8, ccb->name8_len)) {
            was = was || c->name_going;
            /* ignore any whose cleanup is already done */
            c->name_going = going && (!c->closed || c == ccb);
            if (!going)
                c->posix_delete = false;
            if (gone && c->fcb == file)
                c->delete_on_close = false;
        }
    }
    if (going && !was)
        file->names_going++;
    else if (!going && was)
        file->names_going--;
    ExReleaseResourceLite(&vcb->resource);
}

void e4_name_goes(e4_fcb* file, const e4_ccb* ccb) { note(file, ccb, true, false); }
void e4_name_stays(e4_fcb* file, const e4_ccb* ccb) { note(file, ccb, false, false); }
void e4_name_gone(e4_fcb* file, const e4_ccb* ccb) { note(file, ccb, false, true); }

/* Whether whatever the handle refers to has been deleted or is about to be. This is either one
 * of a file's names, or a stream. */
bool e4_is_going(const e4_fcb* fcb, const e4_ccb* ccb) {
    if (fcb->base)
        return fcb->delete_pending || fcb->deleted;
    return fcb->deleted || (ccb && ccb->name_going) || (ccb && ccb->by_id && fcb->names_going && is_last_name(fcb));
}

/* Whether this name of a file is about to be deleted. If parent is 0 it was opened by ID, and
 * this is about its only name. */
bool e4_name_is_going(e4_fcb* file, uint32_t parent, const char* name, unsigned len) {
    e4_vcb* vcb = file->vcb;
    bool going = false;

    if (!file->names_going)
        return false;
    if (!parent)
        return is_last_name(file);
    ExAcquireResourceSharedLite(&vcb->resource, TRUE);
    for (LIST_ENTRY* le = file->ccbs.Flink; le != &file->ccbs && !going; le = le->Flink) {
        const e4_ccb* c = CONTAINING_RECORD(le, e4_ccb, of_file);

        going = c->name_going && has_name(c, parent, name, len);
    }
    ExReleaseResourceLite(&vcb->resource);
    return going;
}

static void hand_on(const e4_ccb* from, e4_ccb* to) {
    ExAcquireResourceExclusiveLite(&from->vcb->name_lock, TRUE);
    to->parent = from->parent;
    to->name8_len = from->name8_len;
    RtlCopyMemory(to->name8, from->name8, from->name8_len);
    to->name_going = true;
    ExReleaseResourceLite(&from->vcb->name_lock);
}

/* Called when a handle is being closed. Returns true if its name has to be deleted now. */
bool e4_name_let_go(e4_fcb* file, e4_ccb* ccb) {
    e4_vcb* vcb = file->vcb;
    e4_ccb* nameless = NULL;
    bool kept = false;

    if (!ccb->name_going || ccb->posix_delete)
        return ccb->name_going;
    ExAcquireResourceExclusiveLite(&vcb->resource, TRUE);
    for (LIST_ENTRY* le = file->ccbs.Flink; le != &file->ccbs && !kept; le = le->Flink) {
        e4_ccb* c = CONTAINING_RECORD(le, e4_ccb, of_file);

        if (c == ccb || c->closed)
            continue;
        kept = has_name(c, ccb->parent, ccb->name8, ccb->name8_len);
        if (c->by_id)
            nameless = c;
    }
    if (!kept && nameless && is_last_name(file)) {
        hand_on(ccb, nameless);
        kept = true;
    }
    if (kept)
        ccb->name_going = false;        /* another handle is taking care of it */
    ExReleaseResourceLite(&vcb->resource);
    return !kept;
}
