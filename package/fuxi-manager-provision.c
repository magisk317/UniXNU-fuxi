/*
 * fuxi-manager-provision - one-shot first-boot installer for the bundled
 * jailbreak package managers (Sileo / Zebra).
 *
 * The ipas ride the boot addon as /usr/libexec/manager-*.ipa (build-time
 * selection: MANAGERS=sileo|zebra|all). This driver runs once at load, hands
 * each ipa to unixnu-appinst (the AppSync-gated installer: with appsync=0 in
 * boot-args the kernel refuses the install and we just log the failure), and
 * leaves /var/tmp/fuxi-managers-provisioned so boots after the first are
 * silent. Delete the marker to force a retry.
 *
 * Console convention (fleet rule): launchd never wires job stdout, so we
 * open /dev/console + line-buffer ourselves; every line carries the
 * [fuxi-managers] tag for the uart/QUD census.
 */
#include <fcntl.h>
#include <glob.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#define MARKER "/var/tmp/fuxi-managers-provisioned"
#define APPINST "/usr/libexec/unixnu-appinst"

static const struct {
    const char *match;
    const char *bid;
} kBids[] = {
    {"Sileo", "org.coolstar.SileoStore"},
    {"Zebra", "xyz.willy.Zebra"},
};

int main(void)
{
    glob_t g;
    size_t i;
    int fd = open("/dev/console", O_WRONLY);
    if (fd >= 0) {
        dup2(fd, STDOUT_FILENO);
        dup2(fd, STDERR_FILENO);
        if (fd > 2)
            close(fd);
    }
    setvbuf(stdout, NULL, _IOLBF, 0);

    if (access(MARKER, F_OK) == 0) {
        printf("[fuxi-managers] already provisioned; remove %s to retry\n", MARKER);
        return 0;
    }
    if (glob("/usr/libexec/manager-*.ipa", 0, NULL, &g) != 0 || g.gl_matchc == 0) {
        printf("[fuxi-managers] no bundled managers; nothing to do\n");
        return 0;
    }
    printf("[fuxi-managers] provisioning %zu manager bundle(s)\n", (size_t)g.gl_matchc);
    for (i = 0; i < g.gl_matchc; i++) {
        const char *path = g.gl_pathv[i];
        const char *bid = NULL;
        size_t k;
        pid_t pid;
        int status = 0;
        for (k = 0; k < sizeof(kBids) / sizeof(kBids[0]); k++) {
            if (strstr(path, kBids[k].match) != NULL) {
                bid = kBids[k].bid;
                break;
            }
        }
        if (bid == NULL) {
            printf("[fuxi-managers] skip %s (no bundle id map)\n", path);
            continue;
        }
        printf("[fuxi-managers] install %s bid=%s\n", path, bid);
        fflush(NULL);
        pid = fork();
        if (pid < 0) {
            printf("[fuxi-managers] fork failed for %s\n", path);
            continue;
        }
        if (pid == 0) {
            execl(APPINST, "unixnu-appinst", bid, path, (char *)NULL);
            _exit(127);
        }
        waitpid(pid, &status, 0);
        printf("[fuxi-managers] %s -> %s (status 0x%x)\n", path,
               (WIFEXITED(status) && WEXITSTATUS(status) == 0) ? "ok" : "FAILED",
               status);
    }
    globfree(&g);
    {
        int m = open(MARKER, O_CREAT | O_WRONLY | O_TRUNC, 0644);
        if (m >= 0)
            close(m);
    }
    printf("[fuxi-managers] done\n");
    return 0;
}
