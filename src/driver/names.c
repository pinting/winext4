/* SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (C) 2026 Dénes Tornyi
 *
 * Names that are to be deleted. What is deleted is one name of a file, not the file: who has it open by another one
 * notices nothing, can delete that one too, and others can go on opening the file by it. So it's noted with the handles:
 * with all those by the name, and the name goes when the last of them is closed. Who has the file open by its ID has no
 * name, but as on NTFS, the file's last one stays as long: it's handed on to such a handle. The file's main is held
 * exclusively by who changes anything here. */

#include "winext4.h"

/* (what a handle by ID is called, if it is, is just one of the file's names: links.c) */
static bool has_name(const e4_ccb* c, const e4_fcb* file, uint32_t parent, const char* name, unsigned len) {
    return e4_file_of(c->fcb) == file && (!c->by_id || c->name_going) && c->parent == parent && c->name8_len == len &&
           RtlEqualMemory(c->name8, name, len);
}

/* whether the file has no other name than the one that is to go */
static bool is_last_name(const e4_fcb* file) { return file->is_dir || file->attr.links <= 1; }

/* notes with all handles by ccb's name what comes of it */
static void note(e4_fcb* file, const e4_ccb* ccb, bool going, bool gone) {
    e4_vcb* vcb = file->vcb;
    bool was = false;

    ExAcquireResourceExclusiveLite(&vcb->resource, TRUE);
    for (LIST_ENTRY* le = vcb->ccbs.Flink; le != &vcb->ccbs; le = le->Flink) {
        e4_ccb* c = CONTAINING_RECORD(le, e4_ccb, list);

        if (has_name(c, file, ccb->parent, ccb->name8, ccb->name8_len)) {
            was = was || c->name_going;
            /* (one whose cleanup is over isn't asked any more) */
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

/* whether what the handle is for, a file by one of its names or a stream, is to be deleted, or is already */
bool e4_is_going(const e4_fcb* fcb, const e4_ccb* ccb) {
    if (fcb->base)
        return fcb->delete_pending || fcb->deleted;
    return fcb->deleted || (ccb && ccb->name_going) || (ccb && ccb->by_id && fcb->names_going && is_last_name(fcb));
}

/* whether a file is to lose the name; parent 0 (it's opened by its ID): its only one */
bool e4_name_is_going(e4_fcb* file, uint32_t parent, const char* name, unsigned len) {
    e4_vcb* vcb = file->vcb;
    bool going = false;

    if (!file->names_going)
        return false;
    if (!parent)
        return is_last_name(file);
    ExAcquireResourceSharedLite(&vcb->resource, TRUE);
    for (LIST_ENTRY* le = vcb->ccbs.Flink; le != &vcb->ccbs && !going; le = le->Flink) {
        const e4_ccb* c = CONTAINING_RECORD(le, e4_ccb, list);

        going = c->name_going && has_name(c, file, parent, name, len);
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

/* The handle is being closed: whether its name goes now */
bool e4_name_let_go(e4_fcb* file, e4_ccb* ccb) {
    e4_vcb* vcb = file->vcb;
    e4_ccb* nameless = NULL;
    bool kept = false;

    if (!ccb->name_going || ccb->posix_delete)
        return ccb->name_going;
    ExAcquireResourceExclusiveLite(&vcb->resource, TRUE);
    for (LIST_ENTRY* le = vcb->ccbs.Flink; le != &vcb->ccbs && !kept; le = le->Flink) {
        e4_ccb* c = CONTAINING_RECORD(le, e4_ccb, list);

        if (c == ccb || c->closed || e4_file_of(c->fcb) != file)
            continue;
        kept = has_name(c, file, ccb->parent, ccb->name8, ccb->name8_len);
        if (c->by_id)
            nameless = c;
    }
    if (!kept && nameless && is_last_name(file)) {
        hand_on(ccb, nameless);
        kept = true;
    }
    if (kept)
        ccb->name_going = false;        /* (another one takes care of it) */
    ExReleaseResourceLite(&vcb->resource);
    return !kept;
}
