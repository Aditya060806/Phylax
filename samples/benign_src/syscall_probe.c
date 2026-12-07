/* Benign program that touches a known set of system calls, so tests can
 * check that syscall recovery finds the same names on every chip.
 * It is only compiled and statically analysed, never run. */
#include <sys/socket.h>
#include <sys/prctl.h>
#include <netinet/in.h>
#include <signal.h>
#include <unistd.h>
#include <string.h>

int main(void) {
    int s = socket(AF_INET, SOCK_STREAM, 0);
    int one = 1;
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    struct sockaddr_in a;
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_port = htons(8080);
    bind(s, (struct sockaddr *)&a, sizeof a);
    listen(s, 1);
    prctl(PR_SET_NAME, "probe");
    if (fork() == 0) { setsid(); _exit(0); }
    kill(getpid(), 0);
    return 0;
}
