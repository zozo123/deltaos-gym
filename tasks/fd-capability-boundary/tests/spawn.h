#ifndef DELTAOS_SPAWN_H
#define DELTAOS_SPAWN_H

/* Run the worker once with authorized_fd shared at 3 and no higher descriptors.
 * Change descriptor flags only in the child. Reap it before returning.
 * Return zero only for a normal exit with status zero. */
int run_worker(const char *worker_executable, int authorized_fd);

#endif
