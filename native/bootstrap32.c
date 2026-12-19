#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include "android_env32.h"

/*
 * Temporary root command daemon (32-bit, runs as uid 0).
 *
 * File-based command protocol (used by Whizuku's DfrootRoot.kt and adb):
 *   - /data/local/tmp/dfroot_cmd.sh   command script (0666)
 *   - /data/local/tmp/dfroot_req      request flag (unlinked before execution)
 *   - /data/local/tmp/dfroot_out.txt  combined stdout/stderr (0666)
 *   - /data/local/tmp/dfroot_done     completion flag (0666, created after exit)
 *
 * The usermodehelper environment only provides PATH=/system/bin, whereas
 * app_process / ART / Shizuku starters require the full Android environment
 * captured in android_env32.h.
 */

#define TMP_DIR   "/data/local/tmp"
#define CMD_FILE  "/data/local/tmp/dfroot_cmd.sh"
#define REQ_FILE  "/data/local/tmp/dfroot_req"
#define DONE_FILE "/data/local/tmp/dfroot_done"
#define OUT_FILE  "/data/local/tmp/dfroot_out.txt"

#define POLL_INTERVAL_US 100000

static void touch_file(const char *path)
{
    int fd = open(path, O_CREAT | O_WRONLY | O_TRUNC, 0666);
    if (fd >= 0) close(fd);
    chmod(path, 0666);
}

static void setup_env(void)
{
    for (int i = 0; kAndroidEnv[i][0]; i++)
        setenv(kAndroidEnv[i][0], kAndroidEnv[i][1], 1);
}

static void prepare_ctl(void)
{
    /* Allow untrusted_app (e.g. Whizuku) to manage the request/response files. */
    chmod(TMP_DIR, 0777);
    unlink(REQ_FILE);
    unlink(DONE_FILE);

    touch_file(OUT_FILE);
    /* Create CMD_FILE last because clients check its existence for readiness. */
    touch_file(CMD_FILE);
}

static void run_script(void)
{
    int out_fd = open(OUT_FILE, O_CREAT | O_WRONLY | O_TRUNC, 0666);
    if (out_fd >= 0)
        chmod(OUT_FILE, 0666);

    pid_t pid = fork();
    if (pid == 0) {
        if (out_fd >= 0) {
            dup2(out_fd, STDOUT_FILENO);
            dup2(out_fd, STDERR_FILENO);
            if (out_fd > STDERR_FILENO)
                close(out_fd);
        }

        /*
         * Execute command scripts in u:r:shell:s0 so servicemanager's userspace
         * SELinux checks permit Binder service lookups (package/activity/etc.).
         */
        int cfd = open("/proc/self/attr/current", O_WRONLY);
        if (cfd >= 0) {
            const char *ctx = "u:r:shell:s0";
            (void)write(cfd, ctx, strlen(ctx));
            close(cfd);
        }

        execl("/system/bin/sh", "sh", CMD_FILE, (char *)0);
        _exit(127);
    }

    if (out_fd >= 0)
        close(out_fd);

    if (pid > 0) {
        int st = 0;
        while (waitpid(pid, &st, 0) < 0 && errno == EINTR) {}
    }

    chmod(OUT_FILE, 0666);
}

int main(void)
{
    umask(0);
    signal(SIGPIPE, SIG_IGN);
    setup_env();
    prepare_ctl();

    for (;;) {
        if (access(REQ_FILE, F_OK) == 0) {
            unlink(REQ_FILE);
            unlink(DONE_FILE);
            run_script();
            touch_file(DONE_FILE);
        }
        usleep(POLL_INTERVAL_US);
    }
}
