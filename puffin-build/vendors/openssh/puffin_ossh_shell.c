/*
 * puffin-build/vendors/openssh/puffin_ossh_shell.c
 *
 * The login shell of the harness's accounts (sshpuffin/harness/openssh): it reads its input until
 * it ends and writes nothing, whatever its arguments (`-c <command>` for an exec request).
 *
 * sshd's session child runs it for a shell or exec request. A shell that writes (`/bin/cat` printed
 * an error for `-c`, a terminal echoed) makes sshd send channel data on its own time, after the
 * harness has taken the PUT as settled: the wire oracle then reads that output as an answer to the
 * next input (FR1 on the first OpenSSH campaign). This one only ends, once its input does.
 */
#include <unistd.h>

int main(void)
{
    char buf[4096];
    while (read(STDIN_FILENO, buf, sizeof(buf)) > 0)
        ;
    return 0;
}
