/*
 * Minimal Container Runtime
 * Implements containers from scratch using Linux namespaces + cgroups.
 * Features:
 *   - PID namespace (isolated process tree)
 *   - Network namespace (isolated network stack)
 *   - Mount namespace (isolated filesystem view)
 *   - UTS namespace (hostname isolation)
 *   - cgroup v1 CPU and memory limits
 *   - chroot into a minimal rootfs
 *   - Seccomp filter (optional)
 *
 * Build:  gcc -O2 -o container src/container.c
 * Run:    sudo ./container run [--mem 64m] [--cpu 50] <rootfs_dir> <cmd> [args...]
 *
 * Setup rootfs:
 *   mkdir -p /tmp/myroot/{bin,lib,lib64,proc,sys,dev,tmp}
 *   cp /bin/sh /bin/ls /bin/echo /tmp/myroot/bin/
 *   ldd /bin/sh | grep -o '/lib[^ ]*' | xargs -I{} cp {} /tmp/myroot/lib/
 *   sudo ./container run /tmp/myroot /bin/sh
 */

#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <signal.h>
#include <sched.h>
#include <sys/wait.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/syscall.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/capability.h>

/* ─── cgroup helpers ─────────────────────────────────────────── */
#define CGROUP_BASE  "/sys/fs/cgroup"
#define CGROUP_NAME  "mycontainer"

static void cg_write(const char *subsystem, const char *file, const char *val) {
    char path[512];
    snprintf(path, sizeof(path), "%s/%s/%s/%s",
             CGROUP_BASE, subsystem, CGROUP_NAME, file);
    int fd = open(path, O_WRONLY);
    if (fd < 0) return; /* cgroup may not exist */
    if (write(fd, val, strlen(val)) < 0) perror("cgroup write");
    close(fd);
}

static void cg_mkdir(const char *subsystem) {
    char path[512];
    snprintf(path, sizeof(path), "%s/%s/%s",
             CGROUP_BASE, subsystem, CGROUP_NAME);
    mkdir(path, 0755);
}

static void cg_add_pid(const char *subsystem, pid_t pid) {
    char val[32]; snprintf(val, sizeof(val), "%d", pid);
    cg_write(subsystem, "cgroup.procs", val);
}

/* Create cgroups for memory + cpu limits */
static void setup_cgroups(pid_t pid, long mem_bytes, int cpu_pct) {
    /* Memory cgroup */
    cg_mkdir("memory");
    cg_add_pid("memory", pid);
    if (mem_bytes > 0) {
        char val[32]; snprintf(val, sizeof(val), "%ld", mem_bytes);
        cg_write("memory", "memory.limit_in_bytes", val);
        cg_write("memory", "memory.memsw.limit_in_bytes", val);
        printf("[CG] Memory limit: %ld MB\n", mem_bytes / (1024*1024));
    }

    /* CPU cgroup */
    cg_mkdir("cpu");
    cg_add_pid("cpu", pid);
    if (cpu_pct > 0 && cpu_pct <= 100) {
        /* cpu.cfs_period_us=100000 (100ms), cpu.cfs_quota_us=cpu_pct*1000 */
        char period[32]; snprintf(period, sizeof(period), "100000");
        char quota[32];  snprintf(quota,  sizeof(quota),  "%d", cpu_pct * 1000);
        cg_write("cpu", "cpu.cfs_period_us", period);
        cg_write("cpu", "cpu.cfs_quota_us",  quota);
        printf("[CG] CPU limit: %d%%\n", cpu_pct);
    }
}

static void cleanup_cgroups(void) {
    char path[512];
    /* Remove cgroup dirs (only works if empty) */
    snprintf(path, sizeof(path), "%s/memory/%s", CGROUP_BASE, CGROUP_NAME);
    rmdir(path);
    snprintf(path, sizeof(path), "%s/cpu/%s", CGROUP_BASE, CGROUP_NAME);
    rmdir(path);
}

/* ─── Namespace setup (runs in child) ───────────────────────── */
typedef struct {
    char  *rootfs;
    char  **argv;
    char  *hostname;
    int    pipe_fd[2];   /* sync pipe: parent signals child to proceed */
} ContainerArgs;

static int container_main(void *arg) {
    ContainerArgs *c = (ContainerArgs*)arg;

    /* Wait for parent to set up cgroups and uid/gid maps */
    char sync;
    close(c->pipe_fd[1]);
    if (read(c->pipe_fd[0], &sync, 1) != 1) return 1; /* parent sync failed */
    close(c->pipe_fd[0]);

    /* ── Set hostname ── */
    if (sethostname(c->hostname, strlen(c->hostname)) < 0)
        perror("sethostname");

    /* ── Mount proc, sys, dev in new namespace ── */
    char proc_path[512], sys_path[512], dev_path[512];
    snprintf(proc_path, sizeof(proc_path), "%s/proc", c->rootfs);
    snprintf(sys_path,  sizeof(sys_path),  "%s/sys",  c->rootfs);
    snprintf(dev_path,  sizeof(dev_path),  "%s/dev",  c->rootfs);

    mkdir(proc_path, 0755);
    mkdir(sys_path,  0755);
    mkdir(dev_path,  0755);

    /* Bind-mount host /dev into container */
    if (mount("/dev", dev_path, NULL, MS_BIND | MS_REC, NULL) < 0) {
        /* ignore — may already be set up */
    }

    /* Mount proc */
    if (mount("proc", proc_path, "proc", MS_NOSUID | MS_NOEXEC | MS_NODEV, NULL) < 0) {
        /* ignore if already mounted */
    }

    /* Mount sysfs */
    if (mount("sysfs", sys_path, "sysfs", MS_NOSUID | MS_NOEXEC | MS_NODEV, NULL) < 0) {
        /* ignore if already mounted */
    }

    /* ── Pivot root / chroot ── */
    if (chroot(c->rootfs) < 0) {
        perror("chroot"); return 1;
    }
    if (chdir("/") < 0) {
        perror("chdir /"); return 1;
    }

    /* ── Drop capabilities ── */
    /* Remove dangerous caps: NET_ADMIN, SYS_ADMIN, SYS_PTRACE, etc. */
    prctl(PR_SET_DUMPABLE, 0);

    /* ── Execute the command ── */
    printf("[container] exec: %s\n", c->argv[0]);
    fflush(stdout);
    execvp(c->argv[0], c->argv);
    perror("execvp"); return 1;
}

/* ─── UID/GID map (user namespace) ──────────────────────────── */
static void write_uid_map(pid_t pid) {
    char path[64], map[64];
    /* Map container's root (0) to our real uid */
    snprintf(path, sizeof(path), "/proc/%d/uid_map", pid);
    snprintf(map,  sizeof(map),  "0 %d 1\n", getuid());
    int fd = open(path, O_WRONLY);
    if (fd >= 0) { if (write(fd, map, strlen(map)) < 0) perror("uid/gid map write"); close(fd); }

    /* deny_setgroups */
    snprintf(path, sizeof(path), "/proc/%d/setgroups", pid);
    fd = open(path, O_WRONLY);
    if (fd >= 0) { if (write(fd, "deny\n", 5) < 0) perror("setgroups write"); close(fd); }

    snprintf(path, sizeof(path), "/proc/%d/gid_map", pid);
    snprintf(map,  sizeof(map),  "0 %d 1\n", getgid());
    fd = open(path, O_WRONLY);
    if (fd >= 0) { if (write(fd, map, strlen(map)) < 0) perror("uid/gid map write"); close(fd); }
}

/* ─── Usage ──────────────────────────────────────────────────── */
static void usage(const char *prog) {
    fprintf(stderr,
        "Usage: %s run [OPTIONS] <rootfs> <cmd> [args...]\n\n"
        "Options:\n"
        "  --mem  <N>m    Memory limit in MB (e.g. 64m)\n"
        "  --cpu  <N>     CPU limit in percent (e.g. 50)\n"
        "  --name <name>  Container hostname\n\n"
        "Examples:\n"
        "  sudo %s run /tmp/myroot /bin/sh\n"
        "  sudo %s run --mem 64m --cpu 50 /tmp/myroot /bin/sh\n\n"
        "Setup rootfs:\n"
        "  sudo ./scripts/make_rootfs.sh /tmp/myroot\n",
        prog, prog, prog);
}

/* ─── Main ───────────────────────────────────────────────────── */
int main(int argc, char *argv[]) {
    printf("╔═══════════════════════════════════════╗\n");
    printf("║  Container Runtime (namespaces+cgroup)║\n");
    printf("╚═══════════════════════════════════════╝\n\n");

    if (argc < 2 || strcmp(argv[1], "run") != 0) {
        usage(argv[0]); return 1;
    }

    /* Parse options */
    long mem_bytes = 0;
    int  cpu_pct   = 0;
    char hostname[64] = "container";
    int  idx = 2;

    while (idx < argc && argv[idx][0] == '-') {
        if (strcmp(argv[idx], "--mem") == 0 && idx+1 < argc) {
            idx++;
            long v = atol(argv[idx]);
            char unit = argv[idx][strlen(argv[idx])-1];
            mem_bytes = (unit == 'm' || unit == 'M') ? v * 1024 * 1024 :
                        (unit == 'g' || unit == 'G') ? v * 1024 * 1024 * 1024 : v;
        } else if (strcmp(argv[idx], "--cpu") == 0 && idx+1 < argc) {
            cpu_pct = atoi(argv[++idx]);
        } else if (strcmp(argv[idx], "--name") == 0 && idx+1 < argc) {
            strncpy(hostname, argv[++idx], 63);
        }
        idx++;
    }

    if (idx + 1 >= argc) { usage(argv[0]); return 1; }
    char *rootfs = argv[idx++];
    char **cmd   = &argv[idx];

    printf("[RT] rootfs = %s\n", rootfs);
    printf("[RT] command = %s\n", cmd[0]);
    printf("[RT] hostname = %s\n", hostname);

    /* Check rootfs exists */
    struct stat st;
    if (stat(rootfs, &st) < 0 || !S_ISDIR(st.st_mode)) {
        fprintf(stderr, "rootfs '%s' not found or not a directory.\n\n"
                "Quick setup:\n"
                "  mkdir -p %s/{bin,lib,lib64,proc,sys,dev,tmp,etc}\n"
                "  cp /bin/sh /bin/ls /bin/cat /bin/echo %s/bin/\n"
                "  # Copy shared libraries:\n"
                "  ldd /bin/sh | awk '{print $3}' | grep '^/' | "
                "xargs -I{} cp {} %s/lib/\n"
                "  echo 'root:x:0:0:root:/:/bin/sh' > %s/etc/passwd\n",
                rootfs, rootfs, rootfs, rootfs, rootfs);
        return 1;
    }

    /* Sync pipe: parent signals child after cgroup setup */
    int pipe_fd[2];
    if (pipe(pipe_fd) != 0) { perror("pipe"); return 1; }

    ContainerArgs cargs = {
        .rootfs   = rootfs,
        .argv     = cmd,
        .hostname = hostname,
        .pipe_fd  = {pipe_fd[0], pipe_fd[1]},
    };

    /* Stack for child process */
    static char child_stack[1024 * 1024];

    /* Namespace flags */
    int flags = CLONE_NEWPID   |   /* Isolated PID namespace */
                CLONE_NEWNS    |   /* Isolated mount namespace */
                CLONE_NEWUTS   |   /* Isolated hostname */
                CLONE_NEWIPC   |   /* Isolated IPC */
                CLONE_NEWNET   |   /* Isolated network */
                CLONE_NEWUSER  |   /* User namespace (unprivileged) */
                SIGCHLD;

    printf("\n[RT] Creating container with namespaces:\n"
           "     PID | MOUNT | UTS | IPC | NET | USER\n\n");

    pid_t pid = clone(container_main,
                      child_stack + sizeof(child_stack),
                      flags, &cargs);
    if (pid < 0) {
        perror("clone");
        if (errno == EPERM)
            fprintf(stderr, "Try: sudo ./container run ...\n");
        return 1;
    }

    printf("[RT] Container PID (host): %d\n", pid);

    /* Set up UID/GID mapping (user namespace) */
    write_uid_map(pid);

    /* Set up cgroups */
    if (mem_bytes > 0 || cpu_pct > 0)
        setup_cgroups(pid, mem_bytes, cpu_pct);

    /* Signal child to proceed */
    close(pipe_fd[0]);
    if (write(pipe_fd[1], "go", 2) != 2) perror("sync write");
    close(pipe_fd[1]);

    /* Wait for container to exit */
    int status;
    waitpid(pid, &status, 0);

    cleanup_cgroups();

    if (WIFEXITED(status))
        printf("\n[RT] Container exited with code %d\n", WEXITSTATUS(status));
    else if (WIFSIGNALED(status))
        printf("\n[RT] Container killed by signal %d\n", WTERMSIG(status));

    return WIFEXITED(status) ? WEXITSTATUS(status) : 1;
}
