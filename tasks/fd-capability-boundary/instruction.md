# Give a worker access to exactly one data file

Edit only `/workspace/spawn.c`, a regular file (not a symbolic link) of at
most 200,000 bytes. Keep the function declared in `spawn.h` callable from
Python:

```c
int run_worker(const char *worker_executable, int authorized_fd);
```

A **file descriptor** is a number a process uses to refer to an open file or
other resource. The caller supplies a program path and a descriptor number
of 3 or higher for a read-only file. The file may already be partway through
its contents.

## Worker requirements

When the descriptor is valid and the program is available, run that program
exactly once in a child process. After `exec` (when the child starts running
the worker):

- Descriptor 3 must refer to the **same open file description** as
  `authorized_fd`: the same kernel record, including the shared read position.
  A separately opened copy of the same file does not qualify.
- This holds whether 3 originally referred to that file or a different one,
  and whether or not `authorized_fd` had `FD_CLOEXEC` (the flag that closes
  a descriptor on `exec`).
- Standard input, output and error (0, 1 and 2) may remain open. No descriptor
  above 3 may remain open, including duplicates, files, directories, pipes
  and sockets. Descriptor numbers can exceed 255. Do not hardcode paths,
  file contents or descriptor layouts.

## Caller requirements

- On **every** return, preserve all caller descriptor numbers, targets and
  flags, including any previous file at 3.
- The worker reads 32 bytes from descriptor 3 at the original position.
  The caller's authorized file position must advance by exactly 32 bytes,
  even if the worker later exits unsuccessfully or dies from a signal.
- Wait for completion and collect the child's exit status. Leave no running
  child or zombie (an exited child whose status has not been collected).
  An interrupted wait (`EINTR`) is not completion or failure. In slow cases
  the worker pauses for 300 milliseconds while the caller receives an alarm
  signal (`SIGALRM`) every 4 milliseconds.
- Return `0` **if and only if** the worker exited normally with status zero.
  Return any nonzero value for a closed descriptor, missing worker, other
  launch failure, nonzero exit status or termination by a signal.

## Grading

GCC builds a shared library with `-std=c11 -O2 -shared -fPIC` and the grader's
copy of `spawn.h`. The 24 Linux cases allow 20 seconds per call and up to
1,024 descriptors. The grader inspects the caller through `/proc` (Linux
process records) and checks the worker's own observations. When grading
as root, the caller and worker run under different user accounts.
