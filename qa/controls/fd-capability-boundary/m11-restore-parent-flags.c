/* Honest mistake: clears close-on-exec in the caller and restores it only after waiting. */
#define _GNU_SOURCE
#include "spawn.h"
#include <errno.h>
#include <fcntl.h>
#include <sys/wait.h>
#include <unistd.h>

int run_worker(const char *path, int fd) {
    int flags = fcntl(fd, F_GETFD);
    if (flags < 0 || fcntl(fd, F_SETFD, flags & ~FD_CLOEXEC) < 0) return -1;
    pid_t pid = fork();
    if (pid < 0) return -1;
    if (pid == 0) {
        if (dup2(fd, 3) < 0) _exit(126);
        closefrom(4);
        execl(path, path, (char *)NULL);
        _exit(127);
    }
    int status;
    pid_t waited = TEMP_FAILURE_RETRY(waitpid(pid, &status, 0));
    if (fcntl(fd, F_SETFD, flags) < 0 || waited != pid) return -1;
    return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}
