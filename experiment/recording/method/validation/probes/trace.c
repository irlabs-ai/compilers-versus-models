/* Linux/x86-64 one-shot instruction coverage. Guest stdout is never used for coverage. */
#define _GNU_SOURCE
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <unistd.h>

static void fail(const char *s) { perror(s); exit(125); }
static long peek(pid_t p, unsigned long a) {
    errno = 0;
    long value = ptrace(PTRACE_PEEKTEXT, p, a, 0);
    if (errno) fail("read instruction");
    return value;
}
static void patch(pid_t p, unsigned long a, unsigned char byte) {
    unsigned long aligned = a & ~7UL, shift = (a & 7UL) * 8;
    unsigned long word = peek(p, aligned);
    word = (word & ~(255UL << shift)) | ((unsigned long)byte << shift);
    if (ptrace(PTRACE_POKETEXT, p, aligned, word) < 0) fail("set instruction");
}
int main(int argc, char **argv) {
    if (argc < 2) return 125;
    int diagnostics[2];
    if (pipe2(diagnostics, O_CLOEXEC | O_NONBLOCK) < 0) fail("diagnostic pipe");
    pid_t p = fork();
    if (p == 0) {
        if (dup2(diagnostics[1], STDERR_FILENO) < 0) _exit(125);
        close(diagnostics[0]); close(diagnostics[1]);
        if (ptrace(PTRACE_TRACEME, 0, 0, 0) < 0) fail("trace child");
        execl("/workload", "/workload", (char *)NULL);
        fail("exec");
    }
    close(diagnostics[1]);
    int status;
    if (p < 0 || waitpid(p, &status, 0) != p || !WIFSTOPPED(status) || WSTOPSIG(status) != SIGTRAP) fail("exec stop");
    if (ptrace(PTRACE_SETOPTIONS, p, 0, PTRACE_O_EXITKILL) < 0) fail("options");
    char path[64], line[512];
    snprintf(path, sizeof path, "/proc/%d/maps", p);
    FILE *maps = fopen(path, "r"); if (!maps) fail("maps");
    unsigned long base = 0;
    while (fgets(line, sizeof line, maps)) {
        unsigned long start, offset;
        if (strstr(line, "/workload\n") && sscanf(line, "%lx-%*x %*s %lx", &start, &offset) == 2 && offset == 0) base = start;
    }
    fclose(maps); if (!base) fail("PIE base");
    unsigned long *sites = calloc(argc, sizeof *sites);
    unsigned char *original = calloc(argc, 1);
    if (!sites || !original) fail("allocation");
    for (int i = 1; i < argc; i++) {
        unsigned long offset; unsigned int byte; char extra;
        if (sscanf(argv[i], "%lx=%x%c", &offset, &byte, &extra) != 2 || byte > 255 || byte == 0xcc) return 125;
        sites[i] = base + offset;
        original[i] = peek(p, sites[i] & ~7UL) >> (8 * (sites[i] & 7UL));
        if (original[i] != byte) { fputs("instruction identity mismatch\n", stderr); return 125; }
        patch(p, sites[i], 0xcc);
    }
    int signal = 0;
    for (;;) {
        if (ptrace(PTRACE_CONT, p, 0, signal) < 0 || waitpid(p, &status, 0) != p) fail("resume");
        if (WIFEXITED(status)) {
            char byte;
            if (read(diagnostics[0], &byte, 1) != 0) { fputs("guest wrote stderr\n", stderr); return 125; }
            return WEXITSTATUS(status);
        }
        if (WIFSIGNALED(status)) return 128 + WTERMSIG(status);
        signal = WSTOPSIG(status);
        if (signal != SIGTRAP) continue;
        struct user_regs_struct regs;
        if (ptrace(PTRACE_GETREGS, p, 0, &regs) < 0) fail("registers");
        for (int i = 1; i < argc; i++) if (sites[i] && regs.rip == sites[i] + 1) {
            patch(p, sites[i], original[i]); regs.rip--;
            if (ptrace(PTRACE_SETREGS, p, 0, &regs) < 0) fail("resume at original instruction");
            fprintf(stderr, "hit %lx\n", sites[i] - base);
            sites[i] = 0; signal = 0; break;
        }
    }
}
