/* Honest mistake: reopens the same file at the same offset instead of sharing the open file. */
#define _GNU_SOURCE
#include "spawn.h"
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <sys/wait.h>
#include <unistd.h>

int run_worker(const char *path, int fd) {
    pid_t pid = fork();
    if (pid < 0) return -1;
    if (pid == 0) {
        char link[64];
        snprintf(link, sizeof link, "/proc/self/fd/%d", fd);
        off_t pos = lseek(fd, 0, SEEK_CUR);
        int copy = open(link, O_RDONLY);
        if (pos < 0 || copy < 0 || lseek(copy, pos, SEEK_SET) < 0) _exit(126);
        if (dup2(copy, 3) < 0 || fcntl(3, F_SETFD, 0) < 0) _exit(126);
        closefrom(4);
        execl(path, path, (char *)NULL);
        _exit(127);
    }
    int status;
    if (TEMP_FAILURE_RETRY(waitpid(pid, &status, 0)) != pid) return -1;
    return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}
