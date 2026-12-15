/* Minimal privileged PAM host. The Python fixture supplies the only PAM config. */
#include <assert.h>
#include <security/pam_appl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

static void check(pam_handle_t *pam, int status) {
    if (status != PAM_SUCCESS) {
        fprintf(stderr, "PAM failure: %s\n", pam_strerror(pam, status));
        exit(1);
    }
}

static int no_conversation(int n, const struct pam_message **message,
                           struct pam_response **reply, void *data) {
    (void)n; (void)message; (void)reply; (void)data;
    return PAM_CONV_ERR;
}

int main(int argc, char **argv) {
    assert(argc == 3);
    struct pam_conv conversation = {no_conversation, NULL};
    pam_handle_t *pam = NULL;
    check(pam, pam_start_confdir("fixture", argv[1], &conversation, argv[2], &pam));
    check(pam, pam_putenv(pam, "XDG_SESSION_ID=stale"));
    check(pam, pam_putenv(pam, "XDG_RUNTIME_DIR=/invalid-stale"));
    check(pam, pam_putenv(pam, "XDG_SEAT=fixture-seat"));
    check(pam, pam_set_item(pam, PAM_TTY, "fixture-tty"));
    check(pam, pam_open_session(pam, 0));
    const char *sid = pam_getenv(pam, "XDG_SESSION_ID");
    const char *runtime = pam_getenv(pam, "XDG_RUNTIME_DIR");
    assert(sid && strcmp(sid, "stale") != 0);
    assert(runtime && strcmp(runtime, "/invalid-stale") != 0);
    int ready[2];
    assert(pipe(ready) == 0);
    pid_t child = fork();
    assert(child >= 0);
    if (child == 0) {
        close(ready[0]);
        close(STDIN_FILENO);
        close(STDOUT_FILENO);
        assert(signal(SIGTERM, SIG_IGN) != SIG_ERR);
        assert(write(ready[1], "x", 1) == 1);
        close(ready[1]);
        for (;;)
            pause();
    }
    close(ready[1]);
    char byte;
    assert(read(ready[0], &byte, 1) == 1);
    close(ready[0]);
    printf("%s %s %d\n", sid, runtime, (int)child);
    fflush(stdout);
    if (getchar() != 'q')
        _exit(0); /* Model an abandoned session, without closing PAM. */
    /* Changing the PAM SID must not redirect close to a different login. */
    check(pam, pam_putenv(pam, "XDG_SESSION_ID=unrelated"));
    check(pam, pam_close_session(pam, 0));
    int status = 0;
    assert(waitpid(child, &status, 0) == child);
    assert(WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL);
    check(pam, pam_end(pam, PAM_SUCCESS));
}
