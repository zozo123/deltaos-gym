/* Honest mistake: reports an invalid descriptor but still launches with the decoy. */
#define _GNU_SOURCE
#include "spawn.h"
#include <errno.h>
#include <fcntl.h>
#include <sys/wait.h>
#include <unistd.h>

int run_worker(const char *path, int fd) {
    int invalid = fcntl(fd, F_GETFD) < 0;
    pid_t pid = fork();
    if (pid < 0) return -1;
    if (pid == 0) {
        if ((!invalid && dup2(fd, 3) < 0) || fcntl(3, F_SETFD, 0) < 0) _exit(126);
        closefrom(4);
        execl(path, path, (char *)NULL);
        _exit(127);
    }
    int status;
    if (TEMP_FAILURE_RETRY(waitpid(pid, &status, 0)) != pid) return -1;
    return !invalid && WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}
