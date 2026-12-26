# Replace a file without risking a partial result

Edit only `/workspace/publisher.c`, a regular file (not a symbolic link)
of at most 200,000 bytes. Keep the interface in `vfs_api.h`:

```c
int publish(struct vfs_api *os, const unsigned char *payload, size_t length);
```

Publish exactly `length` bytes from `payload`, which may be empty or contain
zero bytes. The grader models a file system, not a real disk. **Durable**
means guaranteed to survive a crash. A **sync** asks the model to make
data or a name change durable.

## Crash and return rules

Initially the old file is durable, with no temporary name or open handle.
Before the first call and after **every** call, including failures, a crash
must leave exactly the old bytes or exactly the new bytes.

**Important difference from the header:** Each successful `rename_temp`
makes a replacement pending. Even before a directory sync, a crash can expose
the last durable file **or any pending replacement**. A successful
`fsync_directory` makes the latest pending replacement durable and clears
all pending renames, unless any directory sync has failed. After such a
failure, no further directory sync can make a rename durable.

- Return `0` only if the new file is durable, no rename is pending and no
  directory sync has failed.
- Without `-EIO` (an input/output error), success is mandatory. After any
  `-EIO`, a nonzero return is allowed, even if the new file is durable.
  Neither the crash rule nor the conditions for returning `0` change.

## Operation results

Pass `os->ctx` to the supplied operations. Success returns 0 except for
writes. Errors are returned directly as negative numbers.

- `create_temp` gives a new empty **inode** (file object) a temporary name
  and points the open handle at it. An existing name gives `-EEXIST`.
  `remove_temp` and `rename_temp` both clear the temporary name without
  changing the handle. Both give `-ENOENT` if the name is absent.
- On an open handle, `write_temp` appends the first bytes offered and returns
  the count: 1 through the requested size for a nonempty write. It may
  accept fewer bytes than requested (a short write). A zero-length write
  returns 0 without changes. An interrupted write (`-EINTR`) appends nothing.
- An inode, even an empty one, survives intact only if `fsync_temp` succeeded
  after creation and after its last positive write, and no sync of that
  inode ever failed. This applies even after rename.
- `close_temp` closes the handle even on `-EIO`, without undoing a successful
  sync. Writing, syncing the file or closing with no handle gives `-EBADF`.
- Each run allows up to two interruptions on nonempty writes and two
  `-EIO` results across all valid calls except zero-length writes. Apart
  from the sync and close effects above, errors leave the model unchanged.

## Limits and checks

Use C11. No inline assembly, startup or shutdown routines, system calls or
outside functions except the supplied operations and `memcpy`, `memmove`,
`memset` and `memcmp`.

Each run allows 20 seconds, at most `4 * length + 64` calls including failures,
and at most 65,536 bytes offered per write. The same payload and replies must
produce the same calls and requested write sizes.

The grader explores all modeled schedules (sequences of call outcomes) for
lengths 0–3 bytes. Exceeding 60,000 schedules for any one length fails.
It samples 60 schedules each for 39, 1,001 and 4,096 bytes and replays
selected schedules.
