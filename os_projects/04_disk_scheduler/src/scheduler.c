/*
 * Disk I/O Scheduler Simulator
 * Implements: FCFS, SSTF, LOOK, C-LOOK, SCAN, C-SCAN, Deadline
 * Run:  gcc -O2 -o scheduler src/scheduler.c && ./scheduler
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <limits.h>

#define MAX_REQUESTS 1024
#define DISK_SIZE    500    /* cylinders 0-499 */

typedef struct {
    int cylinder;
    int arrival;
    int deadline;   /* for deadline scheduler */
    int id;
} Request;

/* ─── Helpers ────────────────────────────────────────────────── */
static int abs_diff(int a, int b) { return a > b ? a-b : b-a; }

static void print_header(const char *name, int n, int head) {
    printf("\n╔══════════════════════════════════════╗\n");
    printf("║  %-36s║\n", name);
    printf("╠══════════════════════════════════════╣\n");
    printf("  Initial head: %d  |  Requests: %d\n", head, n);
}

static void print_seek(int *order, int n, int head, const char *alg) {
    (void)alg; /* label printed by caller */
    long total_seek = 0;
    int cur = head;
    printf("  Sequence: %d", cur);
    for (int i = 0; i < n; i++) {
        total_seek += abs_diff(cur, order[i]);
        cur = order[i];
        printf(" → %d", cur);
    }
    printf("\n  Total seek = %ld cylinders\n", total_seek);
}

/* ─── FCFS ───────────────────────────────────────────────────── */
void sched_fcfs(Request *q, int n, int head) {
    print_header("FCFS (First Come First Served)", n, head);
    int order[MAX_REQUESTS];
    for (int i = 0; i < n; i++) order[i] = q[i].cylinder;
    print_seek(order, n, head, "FCFS");
}

/* ─── SSTF (Shortest Seek Time First) ───────────────────────── */
void sched_sstf(Request *q, int n, int head) {
    print_header("SSTF (Shortest Seek Time First)", n, head);
    int visited[MAX_REQUESTS] = {0};
    int order[MAX_REQUESTS];
    int cur = head;
    for (int i = 0; i < n; i++) {
        int best = -1, best_dist = INT_MAX;
        for (int j = 0; j < n; j++) {
            if (!visited[j] && abs_diff(cur, q[j].cylinder) < best_dist) {
                best_dist = abs_diff(cur, q[j].cylinder);
                best = j;
            }
        }
        visited[best] = 1;
        order[i] = q[best].cylinder;
        cur = q[best].cylinder;
    }
    print_seek(order, n, head, "SSTF");
}

/* ─── SCAN (Elevator) ────────────────────────────────────────── */
void sched_scan(Request *q, int n, int head, int going_up) {
    print_header("SCAN (Elevator)", n, head);
    /* Sort requests */
    int cyls[MAX_REQUESTS];
    for (int i = 0; i < n; i++) cyls[i] = q[i].cylinder;
    for (int i = 0; i < n-1; i++)
        for (int j = i+1; j < n; j++)
            if (cyls[j] < cyls[i]) { int t=cyls[i];cyls[i]=cyls[j];cyls[j]=t; }

    int order[MAX_REQUESTS]; int k=0;
    if (going_up) {
        for (int i = 0; i < n; i++) if (cyls[i] >= head) order[k++] = cyls[i];
        for (int i = n-1; i >= 0; i--) if (cyls[i] < head) order[k++] = cyls[i];
    } else {
        for (int i = n-1; i >= 0; i--) if (cyls[i] <= head) order[k++] = cyls[i];
        for (int i = 0; i < n; i++) if (cyls[i] > head) order[k++] = cyls[i];
    }
    print_seek(order, k, head, "SCAN");
}

/* ─── C-SCAN (Circular SCAN) ─────────────────────────────────── */
void sched_cscan(Request *q, int n, int head) {
    print_header("C-SCAN (Circular SCAN)", n, head);
    int cyls[MAX_REQUESTS];
    for (int i = 0; i < n; i++) cyls[i] = q[i].cylinder;
    for (int i = 0; i < n-1; i++)
        for (int j = i+1; j < n; j++)
            if (cyls[j] < cyls[i]) { int t=cyls[i];cyls[i]=cyls[j];cyls[j]=t; }

    int order[MAX_REQUESTS]; int k=0;
    /* Go up from head to end, wrap to 0, continue to head */
    for (int i = 0; i < n; i++) if (cyls[i] >= head) order[k++] = cyls[i];
    for (int i = 0; i < n; i++) if (cyls[i] <  head) order[k++] = cyls[i];
    print_seek(order, k, head, "C-SCAN");
}

/* ─── LOOK ───────────────────────────────────────────────────── */
void sched_look(Request *q, int n, int head) {
    print_header("LOOK", n, head);
    int cyls[MAX_REQUESTS];
    for (int i = 0; i < n; i++) cyls[i] = q[i].cylinder;
    for (int i = 0; i < n-1; i++)
        for (int j = i+1; j < n; j++)
            if (cyls[j] < cyls[i]) { int t=cyls[i];cyls[i]=cyls[j];cyls[j]=t; }

    /* Find insertion point */
    int order[MAX_REQUESTS]; int k=0;
    for (int i = 0; i < n; i++) if (cyls[i] >= head) order[k++] = cyls[i];
    for (int i = n-1; i >= 0; i--) if (cyls[i] < head) order[k++] = cyls[i];
    print_seek(order, k, head, "LOOK");
}

/* ─── C-LOOK ─────────────────────────────────────────────────── */
void sched_clook(Request *q, int n, int head) {
    print_header("C-LOOK (Circular LOOK)", n, head);
    int cyls[MAX_REQUESTS];
    for (int i = 0; i < n; i++) cyls[i] = q[i].cylinder;
    for (int i = 0; i < n-1; i++)
        for (int j = i+1; j < n; j++)
            if (cyls[j] < cyls[i]) { int t=cyls[i];cyls[i]=cyls[j];cyls[j]=t; }

    int order[MAX_REQUESTS]; int k=0;
    for (int i = 0; i < n; i++) if (cyls[i] >= head) order[k++] = cyls[i];
    for (int i = 0; i < n; i++) if (cyls[i] <  head) order[k++] = cyls[i];
    print_seek(order, k, head, "C-LOOK");
}

/* ─── Deadline ───────────────────────────────────────────────── */
void sched_deadline(Request *q, int n, int head) {
    print_header("Deadline Scheduler", n, head);
    /* Simple: prioritize expired deadlines (EDF subset), then SSTF */
    int visited[MAX_REQUESTS] = {0};
    int order[MAX_REQUESTS];
    int cur = head;
    int time = 0;

    for (int i = 0; i < n; i++) {
        /* First check if any request is overdue */
        int urgent = -1;
        for (int j = 0; j < n; j++) {
            if (!visited[j] && time >= q[j].deadline) {
                if (urgent == -1 || abs_diff(cur, q[j].cylinder) <
                                    abs_diff(cur, q[urgent].cylinder))
                    urgent = j;
            }
        }
        if (urgent >= 0) {
            visited[urgent] = 1;
            order[i] = q[urgent].cylinder;
            time += abs_diff(cur, q[urgent].cylinder);
            cur = q[urgent].cylinder;
            printf("  [URGENT] request %d (deadline %d, now %d)\n",
                   q[urgent].id, q[urgent].deadline, time);
            continue;
        }
        /* Otherwise SSTF */
        int best = -1, best_dist = INT_MAX;
        for (int j = 0; j < n; j++) {
            if (!visited[j] && abs_diff(cur, q[j].cylinder) < best_dist) {
                best_dist = abs_diff(cur, q[j].cylinder);
                best = j;
            }
        }
        visited[best] = 1;
        order[i] = q[best].cylinder;
        time += best_dist;
        cur = q[best].cylinder;
    }
    print_seek(order, n, head, "Deadline");
}

/* ─── Main ───────────────────────────────────────────────────── */
int main(void) {
    printf("╔═══════════════════════════════════════════╗\n");
    printf("║    Disk I/O Scheduler Simulator           ║\n");
    printf("╚═══════════════════════════════════════════╝\n");

    /* Sample workload */
    Request queue[] = {
        {98,  0, 50,  1},
        {183, 1, 60,  2},
        {37,  2, 30,  3},
        {122, 3, 100, 4},
        {14,  4, 20,  5},
        {124, 5, 80,  6},
        {65,  6, 40,  7},
        {67,  7, 90,  8},
    };
    int n    = sizeof(queue)/sizeof(queue[0]);
    int head = 53;

    printf("\nRequest queue (cylinder | arrival | deadline | id):\n");
    for (int i = 0; i < n; i++)
        printf("  [%d] cyl=%-4d arr=%-3d deadline=%-3d\n",
               queue[i].id, queue[i].cylinder,
               queue[i].arrival, queue[i].deadline);

    sched_fcfs   (queue, n, head);
    sched_sstf   (queue, n, head);
    sched_scan   (queue, n, head, 1);
    sched_cscan  (queue, n, head);
    sched_look   (queue, n, head);
    sched_clook  (queue, n, head);
    sched_deadline(queue, n, head);

    return 0;
}
