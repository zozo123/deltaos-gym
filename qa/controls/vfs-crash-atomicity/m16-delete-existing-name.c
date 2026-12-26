/* Assumes an existing entry is a stale temporary file it owns. */
#include "vfs_api.h"
#include <errno.h>

int publish(struct vfs_api *os, const unsigned char *payload, size_t length) {
    size_t pos = 0;
    int rc = os->create_temp(os->ctx);
    if (rc == -EEXIST) goto remove;
    if (rc < 0) return -1;
    while (pos < length) {
        long n = os->write_temp(os->ctx, payload + pos, length - pos);
        if (n == -EINTR) continue;
        if (n <= 0 || (size_t)n > length - pos) goto close_and_remove;
        pos += (size_t)n;
    }
    if (os->fsync_temp(os->ctx) < 0) goto close_and_remove;
    /* Even a failed close consumes the descriptor. */
    if (os->close_temp(os->ctx) < 0) goto remove;
    if (os->rename_temp(os->ctx) < 0) goto remove;
    return os->fsync_directory(os->ctx) < 0 ? -1 : 0;

close_and_remove:
    (void)os->close_temp(os->ctx);
remove:
    /* At most two faults, including any failed removal. */
    for (int i = 0; i < 3; ++i)
        if (os->remove_temp(os->ctx) != -EIO) break;
    return -1;
}
