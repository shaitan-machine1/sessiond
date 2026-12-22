/* Private PAM host: one transaction in one process, with a controllable close. */
#define _GNU_SOURCE
#include <assert.h>
#include <security/pam_appl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int conversation(int n, const struct pam_message **m, struct pam_response **r, void *data) {
    (void)n; (void)m; (void)r; (void)data;
    return PAM_CONV_ERR;
}
static const char *env(pam_handle_t *p, const char *name) {
    const char *value=pam_getenv(p,name);
    return value ? value : "-";
}
int main(int argc, char **argv) {
    assert(argc==3);
    struct pam_conv conv={conversation,NULL};
    pam_handle_t *pam=NULL;
    assert(pam_start_confdir("public",argv[2],&conv,argv[1],&pam)==PAM_SUCCESS);
    assert(pam_putenv(pam,"XDG_SESSION_ID=forged")==PAM_SUCCESS);
    assert(pam_putenv(pam,"SESSION_RUNTIME_DIR=/forged/session")==PAM_SUCCESS);
    assert(pam_putenv(pam,"XDG_RUNTIME_DIR=/forged/shared")==PAM_SUCCESS);
    int result=pam_open_session(pam,0);
    printf("open %d %s %s %s\n", result, env(pam,"XDG_SESSION_ID"),env(pam,"SESSION_RUNTIME_DIR"),env(pam,"XDG_RUNTIME_DIR"));
    fflush(stdout);
    if (result==PAM_SUCCESS) {
        char line[128]; assert(fgets(line,sizeof line,stdin));
        int closed=pam_close_session(pam,0);
        int again=0;
        if (strcmp(line,"twice\n")==0) again=pam_close_session(pam,0);
        FILE *file=fopen("/proc/self/cgroup","r"); assert(file);
        assert(fgets(line,sizeof line,file)); assert(!fclose(file));
        printf("close %d %d %s",closed,again,line);
        fflush(stdout);
    }
    assert(pam_end(pam,result)==PAM_SUCCESS);
    return 0;
}
