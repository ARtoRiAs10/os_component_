/*
 * Minimal Type-2 KVM Hypervisor
 * Uses the Linux KVM API (/dev/kvm) via ioctl() to:
 *   1. Create a virtual machine
 *   2. Allocate guest RAM
 *   3. Create a vCPU
 *   4. Set up 16-bit real mode registers
 *   5. Load a tiny guest binary (prints "Hello from Guest!")
 *   6. Execute guest code, handle VM exits
 *
 * Build:  gcc -O2 -o hypervisor src/hypervisor.c
 * Run:    sudo ./hypervisor          (or just ./hypervisor if user is in kvm group)
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <stdint.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <linux/kvm.h>

#define GUEST_MEM_SIZE  (1 << 20)   /* 1 MB guest RAM */
#define GUEST_LOAD_ADDR 0x1000       /* Guest code starts here */

/*
 * Guest "OS": x86 16-bit real-mode binary
 * Prints "Hello from Guest!" using BIOS int 0x10, then halts.
 *
 * Assembly (nasm):
 *   mov  si, msg
 *   .loop:
 *     lodsb
 *     test al, al
 *     jz   .done
 *     mov  ah, 0x0E
 *     int  0x10
 *     jmp  .loop
 *   .done:
 *     hlt
 *   msg: db "Hello from Guest!", 13, 10, 0
 *
 * We use a simpler approach: just call OUT port 0xE9 (QEMU debug port)
 * for each character, then HLT. Our exit handler prints the chars.
 */

static const uint8_t guest_code[] = {
    /* xor ax, ax */
    0x31, 0xC0,
    /* mov ds, ax */
    0x8E, 0xD8,
    /* mov si, offset msg (0x1010) */
    0xBE, 0x14, 0x00,

    /* loop: lodsb */
    0xAC,
    /* test al, al */
    0x84, 0xC0,
    /* jz done */
    0x74, 0x05,
    /* out 0xE9, al  (debug port) */
    0xE6, 0xE9,
    /* jmp loop (-8) */
    0xEB, 0xF7,

    /* done: hlt */
    0xF4,

    /* Padding to align */
    0x90, 0x90, 0x90,

    /* msg: "Hello from Guest!\r\n\0" */
    'H','e','l','l','o',' ','f','r','o','m',' ',
    'G','u','e','s','t','!','\r','\n','\0'
};

/* ─── KVM helper wrappers ────────────────────────────────────── */
static int kvm_ioctl(int fd, unsigned long req, void *arg) {
    int r = ioctl(fd, req, arg);
    if (r < 0) { perror("kvm ioctl"); exit(1); }
    return r;
}

/* ─── Register setup for 16-bit real mode ────────────────────── */
static void setup_regs(int vcpu_fd) {
    struct kvm_regs regs = {0};
    kvm_ioctl(vcpu_fd, KVM_GET_REGS, &regs);
    regs.rip    = GUEST_LOAD_ADDR;  /* CS:IP = 0:0x1000 */
    regs.rsp    = 0x9000;
    regs.rflags = 0x2;              /* reserved bit 1 must be set */
    kvm_ioctl(vcpu_fd, KVM_SET_REGS, &regs);

    struct kvm_sregs sregs;
    kvm_ioctl(vcpu_fd, KVM_GET_SREGS, &sregs);
    /* Flat real mode: CS base = 0, limit = 0xFFFF */
    sregs.cs.base     = 0;
    sregs.cs.limit    = 0xFFFF;
    sregs.cs.selector = 0;
    sregs.cs.type     = 0xB;  /* execute/read, accessed */
    sregs.cs.present  = 1;
    sregs.cs.dpl      = 0;
    sregs.cs.db       = 0;    /* 16-bit */
    sregs.cs.s        = 1;
    sregs.cs.l        = 0;
    sregs.cs.g        = 0;
    sregs.ds = sregs.es = sregs.ss = sregs.fs = sregs.gs = sregs.cs;
    sregs.ds.type = 3;  /* data, read/write, accessed */
    sregs.es = sregs.ss = sregs.ds;
    kvm_ioctl(vcpu_fd, KVM_SET_SREGS, &sregs);
}

/* ─── Main ───────────────────────────────────────────────────── */
int main(void) {
    printf("╔═══════════════════════════════════════╗\n");
    printf("║  Minimal KVM Type-2 Hypervisor        ║\n");
    printf("╚═══════════════════════════════════════╝\n\n");

    /* Open /dev/kvm */
    int kvm_fd = open("/dev/kvm", O_RDWR);
    if (kvm_fd < 0) {
        fprintf(stderr,
                "Cannot open /dev/kvm: %s\n"
                "Ensure KVM is available: ls -la /dev/kvm\n"
                "Add yourself to kvm group: sudo usermod -aG kvm $USER\n",
                strerror(errno));
        return 1;
    }
    printf("[1] Opened /dev/kvm\n");

    /* Check API version */
    int api_ver = ioctl(kvm_fd, KVM_GET_API_VERSION, 0);
    printf("[2] KVM API version: %d\n", api_ver);
    if (api_ver != 12) { fprintf(stderr, "Unexpected KVM version\n"); return 1; }

    /* Create VM */
    int vm_fd = kvm_ioctl(kvm_fd, KVM_CREATE_VM, (void*)0);
    printf("[3] Created VM (fd=%d)\n", vm_fd);

    /* Allocate guest memory */
    uint8_t *guest_mem = mmap(NULL, GUEST_MEM_SIZE,
                              PROT_READ | PROT_WRITE,
                              MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (guest_mem == MAP_FAILED) { perror("mmap guest_mem"); return 1; }
    memset(guest_mem, 0, GUEST_MEM_SIZE);
    printf("[4] Allocated %d KB guest RAM @ host addr %p\n",
           GUEST_MEM_SIZE/1024, guest_mem);

    /* Copy guest code to load address */
    memcpy(guest_mem + GUEST_LOAD_ADDR, guest_code, sizeof(guest_code));
    printf("[5] Loaded guest binary (%zu bytes) → guest addr 0x%x\n",
           sizeof(guest_code), GUEST_LOAD_ADDR);

    /* Map memory to VM */
    struct kvm_userspace_memory_region region = {
        .slot            = 0,
        .flags           = 0,
        .guest_phys_addr = 0,
        .memory_size     = GUEST_MEM_SIZE,
        .userspace_addr  = (uint64_t)guest_mem,
    };
    kvm_ioctl(vm_fd, KVM_SET_USER_MEMORY_REGION, &region);
    printf("[6] Mapped guest RAM (slot 0, GPA 0–1MB)\n");

    /* Create vCPU */
    int vcpu_fd = kvm_ioctl(vm_fd, KVM_CREATE_VCPU, (void*)0);
    printf("[7] Created vCPU 0 (fd=%d)\n", vcpu_fd);

    /* Get kvm_run struct size and mmap it */
    int run_size = kvm_ioctl(kvm_fd, KVM_GET_VCPU_MMAP_SIZE, NULL);
    struct kvm_run *run = mmap(NULL, run_size,
                               PROT_READ | PROT_WRITE, MAP_SHARED, vcpu_fd, 0);
    if (run == MAP_FAILED) { perror("mmap kvm_run"); return 1; }
    printf("[8] Mapped kvm_run struct (%d bytes)\n", run_size);

    /* Set registers for 16-bit real mode */
    setup_regs(vcpu_fd);
    printf("[9] vCPU registers set (16-bit real mode, IP=0x%x)\n\n",
           GUEST_LOAD_ADDR);

    /* Run the guest */
    printf("── Guest Execution ──────────────────────\n");
    int running = 1;
    int exits = 0;

    while (running && exits < 1000) {
        int ret = ioctl(vcpu_fd, KVM_RUN, NULL);
        if (ret < 0 && errno != EINTR) { perror("KVM_RUN"); break; }
        exits++;

        switch (run->exit_reason) {
        case KVM_EXIT_IO:
            if (run->io.direction == KVM_EXIT_IO_OUT &&
                run->io.port == 0xE9) {
                /* Debug port: print characters */
                uint8_t *data = (uint8_t*)run + run->io.data_offset;
                for (uint32_t i = 0; i < run->io.count; i++)
                    putchar(data[i]);
            }
            break;

        case KVM_EXIT_HLT:
            printf("── Guest HLT (halted normally) ──────────\n");
            running = 0;
            break;

        case KVM_EXIT_MMIO:
            /* Guest accessed unmapped MMIO — ignore */
            break;

        case KVM_EXIT_SHUTDOWN:
            printf("[!] Guest triple fault / shutdown\n");
            running = 0;
            break;

        case KVM_EXIT_FAIL_ENTRY:
            printf("[!] KVM_EXIT_FAIL_ENTRY: hardware reason 0x%llx\n",
                   run->fail_entry.hardware_entry_failure_reason);
            running = 0;
            break;

        case KVM_EXIT_INTERNAL_ERROR:
            printf("[!] KVM internal error: suberror %d\n",
                   run->internal.suberror);
            running = 0;
            break;

        default:
            printf("[?] Unhandled exit reason: %d (exits=%d)\n",
                   run->exit_reason, exits);
            running = 0;
            break;
        }
    }

    printf("\n── Summary ──────────────────────────────\n");
    printf("Total VM exits: %d\n", exits);

    /* Print final guest registers */
    struct kvm_regs final_regs;
    ioctl(vcpu_fd, KVM_GET_REGS, &final_regs);
    printf("Final RIP=0x%llx  RAX=0x%llx  RSP=0x%llx\n",
           final_regs.rip, final_regs.rax, final_regs.rsp);

    close(vcpu_fd); close(vm_fd); close(kvm_fd);
    munmap(guest_mem, GUEST_MEM_SIZE);
    munmap(run, run_size);
    return 0;
}
