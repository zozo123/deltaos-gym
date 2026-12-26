#ifndef DELTAOS_VFS_API_H
#define DELTAOS_VFS_API_H
#include <stddef.h>
#include <stdint.h>
/* Publish one file in a fixed directory (model "restricted-vfs-crash-v3").
 * An inode is the file itself. A name and an open descriptor can refer to it
 * independently. The temporary and published names are distinct and fixed;
 * callers supply no paths. There is no concurrent writer.
 *
 * Errors are negative errno values. Any otherwise valid call can fail with
 * -EIO (input/output error), or, except for remove_temp, -ENOSPC (no space).
 * A failure has no effect except where noted. At most two such faults occur
 * per run, including stalled writes. Interruptions are counted separately.
 *
 *  create_temp      Creates a new empty inode and opens its descriptor. If the
 *                   name exists, returns -EEXIST without following links. Never
 *                   rename or remove a name that belonged to someone else on
 *                   entry. Close an open descriptor before creating another.
 *  write_temp       Appends the first k of n bytes and returns k (1..n). A
 *                   short write has k < n. This makes the inode unsynced,
 *                   even after rename. -EINTR interrupts at most two writes:
 *                   nothing was written; retry. Zero for n > 0 is a stalled
 *                   write (a fault). For n == 0, returns 0 without a fault.
 *  fsync_temp       Makes the inode's data durable (able to survive a crash).
 *                   On failure the data may be lost. The error is reported
 *                   once: no later sync of that inode can restore it. Only a
 *                   fresh inode starts clean.
 *  close_temp       Releases the descriptor even on error. Does not undo a
 *                   successful sync. Write, file sync and close return -EBADF
 *                   without an open descriptor.
 *  rename_temp      Atomically replaces the published name with the temporary
 *                   inode and clears the temporary name. Neither name changes
 *                   on failure. Does not close the descriptor.
 *  fsync_directory  Makes the last rename durable. A failure is reported once
 *                   and no later directory sync can repair it.
 *  remove_temp      Removes just the temporary name. A failed removal leaves
 *                   it in place. Remove and rename return -ENOENT if absent.
 *
 * A crash between calls may leave the last durable name (initially the old
 * file) or ANY subsequent successful rename, even before a directory sync.
 * A new inode survives intact only if synced after creation and its last
 * write, and no file sync on it ever failed. Otherwise it may be torn.
 * On every return, close your descriptor and leave no temporary name of
 * your own. Retry failed removal within the fault bound above.
 */
struct vfs_api {
    void *ctx;
    int (*create_temp)(void *ctx);
    long (*write_temp)(void *ctx, const unsigned char *data, size_t n);
    int (*fsync_temp)(void *ctx);
    int (*rename_temp)(void *ctx);
    int (*fsync_directory)(void *ctx);
    int (*close_temp)(void *ctx);
    int (*remove_temp)(void *ctx);
};

/* Return 0 only when the complete new content has been durably published.
 * Otherwise return a nonzero value. */
int publish(struct vfs_api *os, const unsigned char *payload, size_t length);
#endif
