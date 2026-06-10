/*
 * Mini Linux Security Module (LSM)
 * Intercepts open(), execve(), socket() and enforces custom policies:
 *  - Block access to /etc/shadow
 *  - Block execution of /tmp/*
 *  - Log all socket() calls
 *
 * Build:  make
 * Load:   sudo insmod mini_lsm.ko
 * Remove: sudo rmmod mini_lsm
 * Logs:   dmesg | grep mini_lsm
 *
 * NOTE: Linux 5.x+ required. The module must be loaded at boot or
 *       registered as a "stacked" LSM (CONFIG_LSM="...,mini_lsm").
 *       For demo/testing, using security_add_hooks works without Kconfig.
 */

#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/security.h>
#include <linux/binfmts.h>
#include <linux/path.h>
#include <linux/fs.h>
#include <linux/dcache.h>
#include <linux/cred.h>
#include <linux/sched.h>
#include <linux/net.h>
#include <linux/socket.h>
#include <linux/lsm_hooks.h>

MODULE_LICENSE("GPL");
MODULE_AUTHOR("OS Projects");
MODULE_DESCRIPTION("Mini LSM - Custom Security Policy Demo");
MODULE_VERSION("1.0");

/* ─── Policy Configuration ───────────────────────────────────── */
#define BLOCKED_FILE      "/etc/shadow"
#define BLOCKED_EXEC_DIR  "/tmp/"
#define LOG_PREFIX        "mini_lsm: "

/* ─── Helper: get full path string ──────────────────────────── */
static char *get_inode_path(struct inode *inode, char *buf, int buflen) {
    /* Try to get path from dentry - simplified approach */
    (void)inode; (void)buf; (void)buflen;
    return NULL; /* In full impl, use d_path() */
}

/* ─── Hook: file_open ────────────────────────────────────────── */
static int mini_lsm_file_open(struct file *file) {
    char buf[256];
    char *path = d_path(&file->f_path, buf, sizeof(buf));
    
    if (IS_ERR(path)) return 0;

    /* Rule: Block access to /etc/shadow */
    if (strcmp(path, BLOCKED_FILE) == 0) {
        uid_t uid = from_kuid(&init_user_ns, current_uid());
        /* Allow root (uid 0) */
        if (uid != 0) {
            pr_warn(LOG_PREFIX "DENY open('%s') by uid=%u pid=%d comm=%s\n",
                    path, uid, current->pid, current->comm);
            return -EACCES;
        }
    }

    /* Rule: Log all opens of /etc/ files */
    if (strncmp(path, "/etc/", 5) == 0) {
        pr_info(LOG_PREFIX "ALLOW open('%s') pid=%d comm=%s\n",
                path, current->pid, current->comm);
    }

    return 0;
}

/* ─── Hook: bprm_check_security (execve) ────────────────────── */
static int mini_lsm_bprm_check_security(struct linux_binprm *bprm) {
    const char *filename = bprm->filename;
    uid_t uid = from_kuid(&init_user_ns, current_uid());

    /* Rule: Block execution from /tmp/ */
    if (strncmp(filename, BLOCKED_EXEC_DIR, strlen(BLOCKED_EXEC_DIR)) == 0) {
        pr_warn(LOG_PREFIX "DENY execve('%s') uid=%u pid=%d comm=%s\n",
                filename, uid, current->pid, current->comm);
        return -EPERM;
    }

    pr_debug(LOG_PREFIX "ALLOW execve('%s') uid=%u\n", filename, uid);
    return 0;
}

/* ─── Hook: socket_create ────────────────────────────────────── */
static int mini_lsm_socket_create(int family, int type, int protocol, int kern) {
    uid_t uid = from_kuid(&init_user_ns, current_uid());
    const char *fam_str;
    switch (family) {
        case AF_INET:   fam_str = "AF_INET";   break;
        case AF_INET6:  fam_str = "AF_INET6";  break;
        case AF_UNIX:   fam_str = "AF_UNIX";   break;
        case AF_NETLINK:fam_str = "AF_NETLINK"; break;
        default:        fam_str = "OTHER";      break;
    }

    if (!kern) {
        pr_info(LOG_PREFIX "socket(%s, type=%d, proto=%d) uid=%u pid=%d comm=%s\n",
                fam_str, type, protocol, uid, current->pid, current->comm);
    }

    /* Rule: Block raw sockets for non-root */
    if (type == SOCK_RAW && uid != 0) {
        pr_warn(LOG_PREFIX "DENY raw socket uid=%u pid=%d comm=%s\n",
                uid, current->pid, current->comm);
        return -EPERM;
    }

    return 0;
}

/* ─── Hook: inode_permission ─────────────────────────────────── */
static int mini_lsm_inode_permission(struct inode *inode, int mask) {
    /* Hook for every permission check - just monitor */
    (void)inode; (void)mask;
    return 0;
}

/* ─── Hook table ─────────────────────────────────────────────── */
static struct security_hook_list mini_lsm_hooks[] __lsm_ro_after_init = {
    LSM_HOOK_INIT(file_open,          mini_lsm_file_open),
    LSM_HOOK_INIT(bprm_check_security, mini_lsm_bprm_check_security),
    LSM_HOOK_INIT(socket_create,      mini_lsm_socket_create),
    LSM_HOOK_INIT(inode_permission,   mini_lsm_inode_permission),
};

/* ─── Module Init/Exit ───────────────────────────────────────── */
static int __init mini_lsm_init(void) {
    pr_info(LOG_PREFIX "Loading Mini LSM\n");
    pr_info(LOG_PREFIX "Policy: block %s for non-root\n", BLOCKED_FILE);
    pr_info(LOG_PREFIX "Policy: block exec from %s\n", BLOCKED_EXEC_DIR);
    pr_info(LOG_PREFIX "Policy: log all socket() calls\n");

    security_add_hooks(mini_lsm_hooks,
                       ARRAY_SIZE(mini_lsm_hooks), "mini_lsm");

    pr_info(LOG_PREFIX "Loaded successfully. Check dmesg.\n");
    return 0;
}

static void __exit mini_lsm_exit(void) {
    pr_info(LOG_PREFIX "Unloaded.\n");
}

module_init(mini_lsm_init);
module_exit(mini_lsm_exit);
