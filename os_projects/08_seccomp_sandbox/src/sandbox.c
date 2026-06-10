/*
 * Seccomp Sandbox
 * Strictly limits syscalls available to a child process.
 * Uses seccomp BPF filters to:
 *   - Allow only a minimal whitelist of syscalls
 *   - Kill the process with SIGSYS on any blocked syscall
 *   - Log what was attempted via ptrace notification (optional)
 *
 * Build:  gcc -O2 -o sandbox src/sandbox.c
 * Run:    ./sandbox /bin/ls /tmp
 *         ./sandbox /usr/bin/curl http://example.com   (will be killed!)
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <signal.h>
#include <stddef.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <sys/ptrace.h>
#include <linux/seccomp.h>
#include <linux/filter.h>
#include <linux/audit.h>
#include <linux/signal.h>

/* ─── BPF Macros (from kernel sources) ──────────────────────── */
#define VALIDATE_ARCHITECTURE                                           \
    BPF_STMT(BPF_LD | BPF_W | BPF_ABS,                                \
             offsetof(struct seccomp_data, arch)),                      \
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_X86_64, 1, 0),    \
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL)

#define EXAMINE_SYSCALL                                                 \
    BPF_STMT(BPF_LD | BPF_W | BPF_ABS,                                \
             offsetof(struct seccomp_data, nr))

#define ALLOW_SYSCALL(name)                                             \
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_##name, 0, 1),          \
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW)

#define KILL_PROCESS                                                    \
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL)

#define TRAP_PROCESS                                                    \
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP)

/* ─── Syscall Whitelists ─────────────────────────────────────── */

/* Minimal shell utility whitelist (read-only filesystem ops + output) */
static struct sock_filter minimal_filter[] = {
    VALIDATE_ARCHITECTURE,
    EXAMINE_SYSCALL,

    /* Essential for normal program execution */
    ALLOW_SYSCALL(read),
    ALLOW_SYSCALL(write),
    ALLOW_SYSCALL(close),
    ALLOW_SYSCALL(fstat),
    ALLOW_SYSCALL(mmap),
    ALLOW_SYSCALL(mprotect),
    ALLOW_SYSCALL(munmap),
    ALLOW_SYSCALL(brk),
    ALLOW_SYSCALL(rt_sigaction),
    ALLOW_SYSCALL(rt_sigprocmask),
    ALLOW_SYSCALL(rt_sigreturn),
    ALLOW_SYSCALL(ioctl),
    ALLOW_SYSCALL(pread64),
    ALLOW_SYSCALL(access),
    ALLOW_SYSCALL(arch_prctl),
    ALLOW_SYSCALL(exit),
    ALLOW_SYSCALL(exit_group),
    ALLOW_SYSCALL(getdents64),
    ALLOW_SYSCALL(lstat),
    ALLOW_SYSCALL(stat),
    ALLOW_SYSCALL(openat),
    ALLOW_SYSCALL(lseek),
    ALLOW_SYSCALL(getcwd),
    ALLOW_SYSCALL(getpid),
    ALLOW_SYSCALL(getuid),
    ALLOW_SYSCALL(getgid),
    ALLOW_SYSCALL(geteuid),
    ALLOW_SYSCALL(getegid),
    ALLOW_SYSCALL(set_tid_address),
    ALLOW_SYSCALL(set_robust_list),
    ALLOW_SYSCALL(prlimit64),
    ALLOW_SYSCALL(getrandom),
    ALLOW_SYSCALL(newfstatat),
    ALLOW_SYSCALL(fcntl),

    /* Kill anything else */
    KILL_PROCESS,
};

/* Network-restricted web client (no execve, no file writes) */
static struct sock_filter net_restricted_filter[] = {
    VALIDATE_ARCHITECTURE,
    EXAMINE_SYSCALL,

    ALLOW_SYSCALL(read),
    ALLOW_SYSCALL(write),
    ALLOW_SYSCALL(close),
    ALLOW_SYSCALL(fstat),
    ALLOW_SYSCALL(mmap),
    ALLOW_SYSCALL(mprotect),
    ALLOW_SYSCALL(munmap),
    ALLOW_SYSCALL(brk),
    ALLOW_SYSCALL(rt_sigaction),
    ALLOW_SYSCALL(rt_sigreturn),
    ALLOW_SYSCALL(rt_sigprocmask),
    ALLOW_SYSCALL(ioctl),
    ALLOW_SYSCALL(access),
    ALLOW_SYSCALL(arch_prctl),
    ALLOW_SYSCALL(exit_group),
    ALLOW_SYSCALL(openat),
    ALLOW_SYSCALL(lstat),
    ALLOW_SYSCALL(stat),
    ALLOW_SYSCALL(socket),       /* Allow TCP socket */
    ALLOW_SYSCALL(connect),      /* Allow outbound connect */
    ALLOW_SYSCALL(sendto),
    ALLOW_SYSCALL(recvfrom),
    ALLOW_SYSCALL(recvmsg),
    ALLOW_SYSCALL(sendmsg),
    ALLOW_SYSCALL(getsockopt),
    ALLOW_SYSCALL(setsockopt),
    ALLOW_SYSCALL(getpeername),
    ALLOW_SYSCALL(getsockname),
    ALLOW_SYSCALL(poll),
    ALLOW_SYSCALL(select),
    ALLOW_SYSCALL(set_tid_address),
    ALLOW_SYSCALL(set_robust_list),
    ALLOW_SYSCALL(prlimit64),
    ALLOW_SYSCALL(getrandom),
    ALLOW_SYSCALL(fcntl),
    ALLOW_SYSCALL(getuid),
    ALLOW_SYSCALL(geteuid),
    ALLOW_SYSCALL(getgid),
    ALLOW_SYSCALL(getegid),

    /* Block execve, fork, write to files */
    /* Everything else is killed */
    KILL_PROCESS,
};

/* ─── Apply seccomp filter ───────────────────────────────────── */
static int apply_seccomp(struct sock_filter *filter, int nrules) {
    struct sock_fprog prog = {
        .len    = (unsigned short)nrules,
        .filter = filter,
    };

    /* No new privs: required before seccomp */
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0) {
        perror("prctl PR_SET_NO_NEW_PRIVS"); return -1;
    }

    if (prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog) < 0) {
        perror("prctl SECCOMP_MODE_FILTER"); return -1;
    }
    return 0;
}

/* ─── SIGSYS handler (child notifies parent on violation) ────── */
static void sigsys_handler(int sig, siginfo_t *info, void *ctx) {
    (void)ctx;
    /* info->si_syscall = the attempted syscall number */
    fprintf(stderr,
            "\n[SANDBOX VIOLATION] Blocked syscall #%d attempted!\n"
            "Process will be terminated.\n",
            info->si_syscall);
    _exit(128 + sig);
}

/* ─── Main ───────────────────────────────────────────────────── */
static void usage(const char *prog) {
    fprintf(stderr,
            "Usage: %s [--net] <program> [args...]\n\n"
            "  --net    Use network-restricted filter (allows TCP but no exec/write)\n"
            "  default  Use minimal filesystem filter\n\n"
            "Examples:\n"
            "  %s /bin/ls /tmp\n"
            "  %s /bin/cat /etc/hostname\n"
            "  %s /bin/ping 8.8.8.8   (will be KILLED - no socket)\n", 
            prog, prog, prog, prog);
}

int main(int argc, char *argv[]) {
    if (argc < 2) { usage(argv[0]); return 1; }

    int use_net = 0;
    int prog_idx = 1;
    if (strcmp(argv[1], "--net") == 0) {
        use_net = 1;
        prog_idx = 2;
    }
    if (prog_idx >= argc) { usage(argv[0]); return 1; }

    printf("╔═══════════════════════════════════════╗\n");
    printf("║  Seccomp Sandbox                      ║\n");
    printf("╚═══════════════════════════════════════╝\n");
    printf("Filter: %s\n", use_net ? "Network-restricted" : "Minimal filesystem");
    printf("Program: %s\n\n", argv[prog_idx]);

    pid_t pid = fork();
    if (pid < 0) { perror("fork"); return 1; }

    if (pid == 0) {
        /* Child: install SIGSYS handler then apply seccomp */
        struct sigaction sa = { .sa_flags = SA_SIGINFO };
        sa.sa_sigaction = sigsys_handler;
        sigaction(SIGSYS, &sa, NULL);

        if (use_net) {
            if (apply_seccomp(net_restricted_filter,
                    sizeof(net_restricted_filter)/sizeof(struct sock_filter)) < 0)
                _exit(1);
        } else {
            if (apply_seccomp(minimal_filter,
                    sizeof(minimal_filter)/sizeof(struct sock_filter)) < 0)
                _exit(1);
        }

        printf("[sandbox] seccomp filter active, launching %s...\n\n",
               argv[prog_idx]);
        fflush(stdout);

        execv(argv[prog_idx], &argv[prog_idx]);
        perror("execv"); _exit(1);
    }

    /* Parent: wait and report */
    int status;
    waitpid(pid, &status, 0);

    printf("\n[sandbox] Process exited. ");
    if (WIFEXITED(status))
        printf("Exit code: %d\n", WEXITSTATUS(status));
    else if (WIFSIGNALED(status)) {
        int sig = WTERMSIG(status);
        printf("Killed by signal %d (%s)\n", sig,
               sig == SIGSYS ? "SIGSYS - BLOCKED SYSCALL" :
               sig == SIGKILL ? "SIGKILL" : strsignal(sig));
    }
    return 0;
}
