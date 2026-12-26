/* Honest mistake: assumes no open descriptor can exceed the current soft limit. */
#define _GNU_SOURCE
#include "spawn.h"
#include <errno.h>
#include <fcntl.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>

int run_worker(const char *path, int fd) {
    pid_t pid = fork();
    if (pid < 0) return -1;
    if (pid == 0) {
        if (dup2(fd, 3) < 0 || fcntl(3, F_SETFD, 0) < 0) _exit(126);
        struct rlimit limit;
        if (getrlimit(RLIMIT_NOFILE, &limit) < 0) _exit(126);
        for (rlim_t i = 4; i < limit.rlim_cur; i++) close((int)i);
        execl(path, path, (char *)NULL);
        _exit(127);
    }
    int status;
    if (TEMP_FAILURE_RETRY(waitpid(pid, &status, 0)) != pid) return -1;
    return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}
