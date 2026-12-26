#define _GNU_SOURCE
#include "spawn.h"
#include <errno.h>
#include <fcntl.h>
#include <sys/wait.h>
#include <unistd.h>

int run_worker(const char *worker_executable, int authorized_fd) {
    if (!worker_executable || authorized_fd < 0) return -1;

    pid_t pid = fork();
    if (pid < 0) return -1;
    if (pid == 0) {
        /* dup2 makes a new descriptor inheritable, but dup2(3, 3) is a no-op. */
        if (authorized_fd == 3) {
            int flags = TEMP_FAILURE_RETRY(fcntl(3, F_GETFD));
            if (flags < 0 || TEMP_FAILURE_RETRY(fcntl(3, F_SETFD, flags & ~FD_CLOEXEC)) < 0)
                _exit(126);
        } else if (TEMP_FAILURE_RETRY(dup2(authorized_fd, 3)) < 0) {
            _exit(126);
        }

        /* glibc's closefrom covers the whole table, even descriptors opened
         * before the caller lowered its limit. Never scan only to that limit. */
        closefrom(4);
        execl(worker_executable, worker_executable, (char *)NULL);
        _exit(127);
    }

    int status;
    pid_t waited = TEMP_FAILURE_RETRY(waitpid(pid, &status, 0));
    if (waited != pid || !WIFEXITED(status)) return -1;
    return WEXITSTATUS(status);
}
