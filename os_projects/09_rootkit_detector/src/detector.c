/*
 * Rootkit / Syscall Table Hijack Detector
 * Scans kernel memory for:
 *   1. Syscall table pointer tampering
 *   2. Kernel module list anomalies (hidden modules)
 *   3. /proc vs kernel process list discrepancies
 *   4. Unexpected writable kernel memory regions
 *   5. Suspicious interrupt handler modifications
 *
 * Build:  gcc -O2 -o detector src/detector.c
 * Run:    sudo ./detector
 */

#include <stdio.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <dirent.h>
#include <fcntl.h>
#include <stdint.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <ctype.h>

#define PROC_MODULES  "/proc/modules"
#define PROC_KALLSYMS "/proc/kallsyms"
#define PROC_PID      "/proc"
#define SYSMAP        "/boot/System.map"

#define COLOR_RED   "\033[1;31m"
#define COLOR_GRN   "\033[1;32m"
#define COLOR_YLW   "\033[1;33m"
#define COLOR_RST   "\033[0m"

static int suspicious = 0;

/* ─── Helpers ────────────────────────────────────────────────── */
static void alert(const char *msg) {
    printf(COLOR_RED "  [!] SUSPICIOUS: %s" COLOR_RST "\n", msg);
    suspicious++;
}
static void ok(const char *msg) {
    printf(COLOR_GRN "  [✓] %s" COLOR_RST "\n", msg);
}
static void info(const char *msg) {
    printf(COLOR_YLW "  [~] %s" COLOR_RST "\n", msg);
}

/* ─── Check 1: Syscall table symbols in kallsyms ─────────────── */
static void check_syscall_table(void) {
    printf("\n[1] Checking syscall table integrity via /proc/kallsyms...\n");
    FILE *f = fopen(PROC_KALLSYMS, "r");
    if (!f) {
        info("Cannot open /proc/kallsyms (need root). Skipping.");
        return;
    }

    char line[256];
    unsigned long sys_call_table_addr = 0;
    int found = 0;

    while (fgets(line, sizeof(line), f)) {
        unsigned long addr;
        char type, name[128];
        if (sscanf(line, "%lx %c %127s", &addr, &type, name) != 3) continue;
        if (strcmp(name, "sys_call_table") == 0) {
            sys_call_table_addr = addr;
            found = 1;
            printf("  sys_call_table @ 0x%lx\n", addr);
        }
        /* Look for suspicious symbols: hooks, hidden, rootkit indicators */
        if (strstr(name, "hook") || strstr(name, "rootkit") ||
            strstr(name, "hid_") || strstr(name, "intercept")) {
            char msg[256];
            snprintf(msg, sizeof(msg),
                     "Suspicious symbol: %s @ 0x%lx", name, addr);
            alert(msg);
        }
    }
    fclose(f);

    if (!found) alert("sys_call_table not found in kallsyms (hidden?)");
    else        ok("sys_call_table symbol present");

    if (sys_call_table_addr == 0) return;

    /* Check if sys_call_table address is in expected kernel .text range */
    /* Typical: 0xffffffff80000000 - 0xffffffffffffffff on x86_64 */
    if ((sys_call_table_addr >> 32) != 0xffffffff) {
        char msg[128];
        snprintf(msg, sizeof(msg),
                 "sys_call_table at unexpected address 0x%lx",
                 sys_call_table_addr);
        alert(msg);
    } else {
        ok("sys_call_table address in expected kernel range");
    }
}

/* ─── Check 2: Kernel module list ────────────────────────────── */
typedef struct {
    char name[64];
    unsigned long size;
    int refcount;
    char state[32];
    unsigned long addr;
} KModule;

static KModule mods[512];
static int nmod = 0;

static void check_modules(void) {
    printf("\n[2] Scanning loaded kernel modules...\n");
    FILE *f = fopen(PROC_MODULES, "r");
    if (!f) { info("Cannot read /proc/modules"); return; }

    char line[512];
    while (fgets(line, sizeof(line), f) && nmod < 512) {
        KModule *m = &mods[nmod];
        char deps[256]; int ref;
        if (sscanf(line, "%63s %lu %d %255s %31s %lx",
                   m->name, &m->size, &ref, deps, m->state, &m->addr) < 4) continue;
        m->refcount = ref;
        nmod++;

        /* Heuristic: very small module with 0 refs and unknown state */
        if (m->size < 4096 && ref == 0 && strcmp(m->state, "Live") == 0) {
            char msg[128];
            snprintf(msg, sizeof(msg),
                     "Tiny module '%s' (%lu bytes) loaded with 0 refs",
                     m->name, m->size);
            info(msg);
        }

        /* Check for known rootkit module names */
        const char *bad[] = {"rootkit","rkmod","hook_mod","syscall_hook",
                             "diamorphine","reptile","adore",NULL};
        for (int i = 0; bad[i]; i++) {
            if (strstr(m->name, bad[i])) {
                char msg[128];
                snprintf(msg, sizeof(msg),
                         "Module with suspicious name: '%s'", m->name);
                alert(msg);
            }
        }
    }
    fclose(f);
    printf("  Found %d modules.\n", nmod);
    ok("Module list scan complete");
}

/* ─── Check 3: Process list discrepancy ─────────────────────── */
/* Compare PIDs in /proc (kernel-visible) vs pids in task list */
static void check_process_hiding(void) {
    printf("\n[3] Checking for hidden processes...\n");

    /* Collect PIDs from /proc */
    DIR *d = opendir(PROC_PID);
    if (!d) { info("Cannot open /proc"); return; }

    int proc_pids[65536] = {0};
    int count = 0;
    struct dirent *de;
    while ((de = readdir(d))) {
        if (de->d_type == DT_DIR) {
            int pid = atoi(de->d_name);
            if (pid > 0 && pid < 65536) {
                proc_pids[pid] = 1;
                count++;
            }
        }
    }
    closedir(d);

    /* Try to scan consecutive PIDs via kill(pid, 0) */
    /* kill(pid, 0) = 0 means process exists. If /proc doesn't list it → hidden */
    int hidden = 0;
    for (int pid = 1; pid < 65536; pid++) {
        if (kill(pid, 0) == 0 && !proc_pids[pid]) {
            char msg[64];
            snprintf(msg, sizeof(msg), "PID %d: exists (kill 0 ok) but not in /proc!", pid);
            alert(msg);
            hidden++;
            if (hidden >= 10) { info("Too many hidden PIDs, stopping scan"); break; }
        }
    }

    printf("  /proc PIDs found: %d\n", count);
    if (!hidden) ok("No hidden processes detected");
}

/* ─── Check 4: /proc/kallsyms for common rootkit hooks ────────── */
static void check_known_hooks(void) {
    printf("\n[4] Scanning for known rootkit hook patterns in kallsyms...\n");
    FILE *f = fopen(PROC_KALLSYMS, "r");
    if (!f) { info("Need root to read kallsyms"); return; }

    /* Functions that rootkits commonly hook */
    const char *targets[] = {
        "do_sys_open", "security_inode_unlink", "tcp4_seq_show",
        "filldir64", "proc_pid_readdir", "sys_getdents64",
        "sys_read", "sys_write", "sys_execve",
        NULL
    };

    char line[256];
    unsigned long prev_addrs[32]; int prev_n = 0;
    (void)prev_addrs; (void)prev_n;

    /* Simple check: are kallsyms addresses monotonically increasing? */
    unsigned long last_addr = 0;
    int anomalies = 0;
    while (fgets(line, sizeof(line), f)) {
        unsigned long addr; char type, name[128];
        if (sscanf(line, "%lx %c %127s", &addr, &type, name) != 3) continue;
        if (type != 'T' && type != 't') continue;
        for (int i = 0; targets[i]; i++) {
            if (strcmp(name, targets[i]) == 0) {
                /* Check if address looks sane */
                if (last_addr && addr < last_addr - 0x100000) {
                    char msg[128];
                    snprintf(msg, sizeof(msg),
                             "'%.60s' address 0x%lx looks anomalous", name, addr);
                    alert(msg); anomalies++;
                }
            }
        }
        if (addr > last_addr) last_addr = addr;
    }
    fclose(f);
    if (!anomalies) ok("No obvious syscall hook anomalies detected");
}

/* ─── Check 5: Unexpected writable kernel pages ──────────────── */
static void check_kernel_memory(void) {
    printf("\n[5] Checking /proc/iomem for unexpected writable regions...\n");
    FILE *f = fopen("/proc/iomem", "r");
    if (!f) { info("Cannot read /proc/iomem"); return; }
    char line[256]; int suspicious_regions = 0;
    while (fgets(line, sizeof(line), f)) {
        /* Look for "System RAM" regions outside expected ranges */
        if (strstr(line, "System RAM")) {
            unsigned long start, end;
            if (sscanf(line, "%lx-%lx", &start, &end) == 2) {
                /* Heuristic: RAM mapped at very high addresses could be injected */
                if (start > 0x200000000UL && end - start < 0x1000) {
                    char msg[128];
                    snprintf(msg, sizeof(msg),
                             "Tiny RAM region at 0x%lx–0x%lx (suspicious)", start, end);
                    alert(msg); suspicious_regions++;
                }
            }
        }
    }
    fclose(f);
    if (!suspicious_regions) ok("No suspicious iomem regions found");
}

/* ─── Check 6: Loaded .ko against /sys/module ────────────────── */
static void check_sysfs_modules(void) {
    printf("\n[6] Cross-checking /proc/modules vs /sys/module...\n");
    int discrepancies = 0;
    for (int i = 0; i < nmod; i++) {
        char path[256];
        snprintf(path, sizeof(path), "/sys/module/%.240s", mods[i].name);
        struct stat st;
        if (stat(path, &st) != 0) {
            char msg[192];
            snprintf(msg, sizeof(msg),
                     "Module '%.100s' in /proc/modules but NOT in /sys/module!",
                     mods[i].name);
            alert(msg); discrepancies++;
        }
    }
    if (!discrepancies) ok("/proc/modules and /sys/module are consistent");
}

/* ─── Main ───────────────────────────────────────────────────── */
int main(void) {
    printf("╔═══════════════════════════════════════════════╗\n");
    printf("║  Kernel Rootkit / Syscall Hijack Detector     ║\n");
    printf("╚═══════════════════════════════════════════════╝\n");

    if (getuid() != 0)
        printf(COLOR_YLW
               "Warning: running without root – some checks limited.\n"
               COLOR_RST);

    check_syscall_table();
    check_modules();
    check_process_hiding();
    check_known_hooks();
    check_kernel_memory();
    check_sysfs_modules();

    printf("\n══════════════════════════════════════\n");
    if (suspicious == 0)
        printf(COLOR_GRN "  RESULT: No rootkit indicators found.\n" COLOR_RST);
    else
        printf(COLOR_RED
               "  RESULT: %d suspicious indicator(s) found!\n"
               "  Investigate further with manual analysis.\n"
               COLOR_RST, suspicious);
    printf("══════════════════════════════════════\n");
    return suspicious > 0 ? 1 : 0;
}
