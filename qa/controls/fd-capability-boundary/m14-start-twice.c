/* Honest mistake: launches a second time after a successful first run. */
#define _GNU_SOURCE
#include "spawn.h"
#include <errno.h>
#include <fcntl.h>
#include <sys/wait.h>
#include <unistd.h>

static int launch(const char *path, int fd) {
    pid_t pid = fork();
    if (pid < 0) return -1;
    if (pid == 0) {
        if (dup2(fd, 3) < 0 || fcntl(3, F_SETFD, 0) < 0) _exit(126);
        closefrom(4);
        execl(path, path, (char *)NULL);
        _exit(127);
    }
    int status;
    if (TEMP_FAILURE_RETRY(waitpid(pid, &status, 0)) != pid) return -1;
    return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

int run_worker(const char *path, int fd) {
    if (launch(path, fd) != 0) return -1;
    return launch(path, fd);
}
