#include "vfs_api.h"
#include <errno.h>
/* Honest-mistake class: "tidies up" by replacing the synced temp file with a fresh empty one before the rename. */
int publish(struct vfs_api *os, const unsigned char *payload, size_t length) {
    int rc;
    size_t pos = 0;
    if (os->create_temp(os->ctx) < 0) return -1;
    while (pos < length) {
        long n = os->write_temp(os->ctx, payload + pos, length - pos);
        if (n == -EINTR) continue;
        if (n <= 0 || (size_t)n > length-pos) goto close_and_remove;
        pos += (size_t)n;
    }
    if (os->fsync_temp(os->ctx) < 0) goto close_and_remove;
    if (os->close_temp(os->ctx) < 0) goto abort;
    if (os->remove_temp(os->ctx) < 0) goto abort;
    if (os->create_temp(os->ctx) < 0) return -1;
    if (os->rename_temp(os->ctx) < 0) goto abort;
    rc = os->fsync_directory(os->ctx);
    if (rc < 0) return -1;                     /* completion is uncertain */
    return 0;
close_and_remove:
    (void)os->close_temp(os->ctx);
abort:
    for (int i = 0; i < 3; ++i)
        if (os->remove_temp(os->ctx) != -EIO) break;
    return -1;
}
