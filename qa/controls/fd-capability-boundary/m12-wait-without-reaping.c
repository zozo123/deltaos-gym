/* Honest mistake: reads exit status with WNOWAIT but never reaps the child. */
#define _GNU_SOURCE
#include "spawn.h"
#include <errno.h>
#include <fcntl.h>
#include <sys/wait.h>
#include <unistd.h>

int run_worker(const char *path, int fd) {
    pid_t pid = fork();
    if (pid < 0) return -1;
    if (pid == 0) {
        if (dup2(fd, 3) < 0 || fcntl(3, F_SETFD, 0) < 0) _exit(126);
        closefrom(4);
        execl(path, path, (char *)NULL);
        _exit(127);
    }
    siginfo_t info;
    if (TEMP_FAILURE_RETRY(waitid(P_PID, pid, &info, WEXITED | WNOWAIT)) < 0) return -1;
    return info.si_code == CLD_EXITED ? info.si_status : -1;
}
