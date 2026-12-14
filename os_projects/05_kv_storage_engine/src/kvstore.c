/*
 * Key-Value Storage Engine
 * LSM-Tree (Log-Structured Merge Tree) with:
 *   - Write-Ahead Log (WAL) for crash recovery
 *   - In-memory MemTable (sorted skip-list style array)
 *   - SSTable flush when MemTable full
 *   - Compaction of SSTables
 *
 * Build:  gcc -O2 -o kvstore src/kvstore.c
 * Run:    ./kvstore
 */

#include <stdio.h>
#include <sys/stat.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <stdint.h>
#include <time.h>

#define MAX_KEY_LEN    256
#define MAX_VAL_LEN    4096
#define MEMTABLE_MAX   8       /* flush after N entries */
#define MAX_SSTABLES   16
#define DB_DIR         "./kvdb"
#define WAL_PATH       "./kvdb/wal.log"
#define TOMBSTONE      "__DELETED__"

/* ─── Data Structures ────────────────────────────────────────── */
typedef struct {
    char    key[MAX_KEY_LEN];
    char    val[MAX_VAL_LEN];
    int     deleted;
    uint64_t seq;   /* sequence number for ordering */
} Entry;

typedef struct {
    Entry   entries[MEMTABLE_MAX * 4];
    int     count;
    uint64_t next_seq;
} MemTable;

typedef struct {
    char path[256];
    int  count;
    int  level;
} SSTable;

typedef struct {
    MemTable  mem;
    SSTable   tables[MAX_SSTABLES];
    int       table_count;
    int       wal_fd;
    uint64_t  seq;
} KVStore;

static KVStore db;


/* fread that refuses silent short reads (corrupt/truncated files must not
   be interpreted as valid data). */
static size_t must_read(void *ptr, size_t size, size_t nmemb, FILE *f) {
    size_t got = fread(ptr, size, nmemb, f);
    if (got != nmemb) {
        fprintf(stderr, "error: short read (%zu of %zu items)\n", got, nmemb);
        exit(1);
    }
    return got;
}

/* ─── Utilities ──────────────────────────────────────────────── */
static int entry_cmp(const void *a, const void *b) {
    return strcmp(((Entry*)a)->key, ((Entry*)b)->key);
}

static void make_dir(const char *path) {
    /* mkdir(2) directly -- never system(): a crafted path must not be able
       to inject shell commands (previous implementation used system()). */
    if (mkdir(path, 0755) != 0 && errno != EEXIST)
        perror("mkdir");
}

/* ─── WAL ────────────────────────────────────────────────────── */
/* WAL record: "PUT|<seq>|<key>|<val>\n"  or  "DEL|<seq>|<key>\n" */

static int wal_append(const char *op, const char *key, const char *val) {
    char buf[MAX_KEY_LEN + MAX_VAL_LEN + 64];
    if (val)
        snprintf(buf, sizeof(buf), "%s|%llu|%s|%s\n",
                 op, (unsigned long long)db.seq, key, val);
    else
        snprintf(buf, sizeof(buf), "%s|%llu|%s\n",
                 op, (unsigned long long)db.seq, key);
    ssize_t n = write(db.wal_fd, buf, strlen(buf));
    fsync(db.wal_fd);
    return (int)n;
}

static int wal_replay(void) {
    FILE *f = fopen(WAL_PATH, "r");
    if (!f) return 0;
    char line[MAX_KEY_LEN + MAX_VAL_LEN + 64];
    int replayed = 0;
    while (fgets(line, sizeof(line), f)) {
        char *op  = strtok(line, "|");
        char *sqs = strtok(NULL, "|");
        char *key = strtok(NULL, "|");
        char *val = strtok(NULL, "\n");
        if (!op || !sqs || !key) continue;
        uint64_t seq = (uint64_t)strtoull(sqs, NULL, 10);
        if (seq >= db.seq) db.seq = seq + 1;

        if (strcmp(op, "PUT") == 0 && val) {
            Entry *e = &db.mem.entries[db.mem.count];
            snprintf(e->key, MAX_KEY_LEN, "%s", key);
            snprintf(e->val, MAX_VAL_LEN, "%s", val);
            e->deleted = 0; e->seq = seq;
            db.mem.count++;
            replayed++;
        } else if (strcmp(op, "DEL") == 0) {
            Entry *e = &db.mem.entries[db.mem.count];
            snprintf(e->key, MAX_KEY_LEN, "%s", key);
            snprintf(e->val, MAX_VAL_LEN, "%s", TOMBSTONE);
            e->deleted = 1; e->seq = seq;
            db.mem.count++;
            replayed++;
        }
    }
    fclose(f);
    printf("[WAL] Replayed %d entries from crash log.\n", replayed);
    return replayed;
}

/* ─── SSTable ────────────────────────────────────────────────── */
static int sstable_flush(void) {
    if (db.table_count >= MAX_SSTABLES) {
        fprintf(stderr, "Too many SSTables!\n"); return -1;
    }
    /* Sort memtable by key */
    qsort(db.mem.entries, db.mem.count, sizeof(Entry), entry_cmp);

    char path[256];
    snprintf(path, sizeof(path), "%s/sst_%04d.sst", DB_DIR, db.table_count);
    FILE *f = fopen(path, "wb");
    if (!f) { perror("fopen sst"); return -1; }

    /* Write header: count */
    fwrite(&db.mem.count, sizeof(int), 1, f);
    /* Write entries */
    fwrite(db.mem.entries, sizeof(Entry), db.mem.count, f);
    fclose(f);

    SSTable *sst = &db.tables[db.table_count];
    snprintf(sst->path, sizeof(sst->path), "%s", path);
    sst->count = db.mem.count;
    sst->level = 0;
    db.table_count++;

    printf("[SST] Flushed %d entries → %s\n", db.mem.count, path);

    /* Clear memtable and truncate WAL */
    memset(&db.mem, 0, sizeof(MemTable));
    lseek(db.wal_fd, 0, SEEK_SET);
    if (ftruncate(db.wal_fd, 0) != 0) perror("ftruncate wal");
    return 0;
}

/* ─── Compaction (merge two SSTables into one) ───────────────── */
static void compact(void) {
    if (db.table_count < 2) return;
    printf("[COMPACT] Merging SSTable 0 and 1...\n");

    FILE *f0 = fopen(db.tables[0].path, "rb");
    FILE *f1 = fopen(db.tables[1].path, "rb");
    if (!f0 || !f1) { if(f0)fclose(f0); if(f1)fclose(f1); return; }

    int n0, n1;
    must_read(&n0, sizeof(int), 1, f0);
    must_read(&n1, sizeof(int), 1, f1);
    Entry *e0 = malloc(n0 * sizeof(Entry));
    Entry *e1 = malloc(n1 * sizeof(Entry));
    must_read(e0, sizeof(Entry), n0, f0);
    must_read(e1, sizeof(Entry), n1, f1);
    fclose(f0); fclose(f1);

    /* Merge-sort */
    int total = n0 + n1;
    Entry *merged = malloc(total * sizeof(Entry));
    int i=0, j=0, k=0;
    while (i < n0 && j < n1) {
        int cmp = strcmp(e0[i].key, e1[j].key);
        if (cmp < 0)      merged[k++] = e0[i++];
        else if (cmp > 0) merged[k++] = e1[j++];
        else {
            /* Keep newer (higher seq) */
            if (e0[i].seq > e1[j].seq) merged[k++] = e0[i];
            else                        merged[k++] = e1[j];
            i++; j++;
        }
    }
    while (i < n0) merged[k++] = e0[i++];
    while (j < n1) merged[k++] = e1[j++];

    /* Remove tombstones */
    int out = 0;
    for (int x = 0; x < k; x++)
        if (!merged[x].deleted) merged[out++] = merged[x];

    /* Write compacted SSTable */
    char path[256];
    snprintf(path, sizeof(path), "%s/sst_%04d.sst", DB_DIR, db.table_count);
    FILE *fo = fopen(path, "wb");
    fwrite(&out, sizeof(int), 1, fo);
    fwrite(merged, sizeof(Entry), out, fo);
    fclose(fo);
    printf("[COMPACT] %d + %d → %d entries (tombstones removed) → %s\n",
           n0, n1, out, path);

    /* Remove old files */
    remove(db.tables[0].path);
    remove(db.tables[1].path);
    /* Shift tables */
    for (int x = 2; x < db.table_count; x++)
        db.tables[x-2] = db.tables[x];
    db.table_count -= 2;
    SSTable *ns = &db.tables[db.table_count++];
    snprintf(ns->path, sizeof(ns->path), "%s", path);
    ns->count = out; ns->level = 1;

    free(e0); free(e1); free(merged);
}

/* ─── Core API ───────────────────────────────────────────────── */
static int kv_put(const char *key, const char *val) {
    /* Write WAL first */
    db.seq++;
    wal_append("PUT", key, val);

    /* Check if key already in memtable (update) */
    for (int i = 0; i < db.mem.count; i++) {
        if (strcmp(db.mem.entries[i].key, key) == 0) {
            snprintf(db.mem.entries[i].val, MAX_VAL_LEN, "%s", val);
            db.mem.entries[i].seq = db.seq;
            db.mem.entries[i].deleted = 0;
            return 0;
        }
    }

    if (db.mem.count >= MEMTABLE_MAX) {
        sstable_flush();
        if (db.table_count >= 2) compact();
    }

    Entry *e = &db.mem.entries[db.mem.count++];
    snprintf(e->key, MAX_KEY_LEN, "%s", key);
    snprintf(e->val, MAX_VAL_LEN, "%s", val);
    e->deleted = 0; e->seq = db.seq;
    return 0;
}

static int kv_delete(const char *key) {
    db.seq++;
    wal_append("DEL", key, NULL);
    /* Write tombstone to memtable */
    for (int i = 0; i < db.mem.count; i++) {
        if (strcmp(db.mem.entries[i].key, key) == 0) {
            db.mem.entries[i].deleted = 1;
            snprintf(db.mem.entries[i].val, MAX_VAL_LEN, "%s", TOMBSTONE);
            return 0;
        }
    }
    Entry *e = &db.mem.entries[db.mem.count++];
    snprintf(e->key, MAX_KEY_LEN, "%s", key);
    snprintf(e->val, MAX_VAL_LEN, "%s", TOMBSTONE);
    e->deleted = 1; e->seq = db.seq;
    return 0;
}

static const char *kv_get(const char *key) {
    /* Search memtable first (newest) */
    for (int i = db.mem.count-1; i >= 0; i--) {
        if (strcmp(db.mem.entries[i].key, key) == 0) {
            if (db.mem.entries[i].deleted) return NULL;
            return db.mem.entries[i].val;
        }
    }
    /* Search SSTables newest-first */
    for (int t = db.table_count-1; t >= 0; t--) {
        FILE *f = fopen(db.tables[t].path, "rb");
        if (!f) continue;
        int n; must_read(&n, sizeof(int), 1, f);
        Entry *ents = malloc(n * sizeof(Entry));
        must_read(ents, sizeof(Entry), n, f);
        fclose(f);
        /* Binary search (sorted by key) */
        int lo=0, hi=n-1;
        while (lo <= hi) {
            int mid = (lo+hi)/2;
            int cmp = strcmp(ents[mid].key, key);
            if (cmp == 0) {
                static char result[MAX_VAL_LEN];
                if (ents[mid].deleted) { free(ents); return NULL; }
                snprintf(result, MAX_VAL_LEN, "%s", ents[mid].val);
                free(ents); return result;
            }
            if (cmp < 0) lo = mid+1; else hi = mid-1;
        }
        free(ents);
    }
    return NULL;
}

static void kv_scan(const char *prefix) {
    printf("\n[SCAN] Keys with prefix '%s':\n", prefix);
    /* Collect from memtable */
    for (int i = 0; i < db.mem.count; i++) {
        Entry *e = &db.mem.entries[i];
        if (!e->deleted && strncmp(e->key, prefix, strlen(prefix)) == 0)
            printf("  %-20s = %s\n", e->key, e->val);
    }
    /* Collect from SSTables */
    for (int t = 0; t < db.table_count; t++) {
        FILE *f = fopen(db.tables[t].path, "rb");
        if (!f) continue;
        int n; must_read(&n, sizeof(int), 1, f);
        for (int i = 0; i < n; i++) {
            Entry e; must_read(&e, sizeof(e), 1, f);
            if (!e.deleted && strncmp(e.key, prefix, strlen(prefix)) == 0)
                printf("  %-20s = %s  [sst %d]\n", e.key, e.val, t);
        }
        fclose(f);
    }
}

/* ─── Init / Close ───────────────────────────────────────────── */
static void kv_open(void) {
    memset(&db, 0, sizeof(db));
    make_dir(DB_DIR);
    db.wal_fd = open(WAL_PATH, O_CREAT|O_RDWR|O_APPEND, 0644);
    if (db.wal_fd < 0) { perror("WAL open"); exit(1); }
    wal_replay();
}

static void kv_close(void) {
    if (db.mem.count > 0) sstable_flush();
    close(db.wal_fd);
    printf("[DB] Closed.\n");
}

/* ─── Main Demo ──────────────────────────────────────────────── */
int main(void) {
    printf("╔═══════════════════════════════════════╗\n");
    printf("║  LSM-Tree Key-Value Storage Engine    ║\n");
    printf("╚═══════════════════════════════════════╝\n\n");

    kv_open();

    /* Writes */
    printf("[PUT] user:001 = Alice\n");  kv_put("user:001", "Alice");
    printf("[PUT] user:002 = Bob\n");    kv_put("user:002", "Bob");
    printf("[PUT] user:003 = Charlie\n");kv_put("user:003", "Charlie");
    printf("[PUT] cfg:host = localhost\n"); kv_put("cfg:host", "localhost");
    printf("[PUT] cfg:port = 8080\n");   kv_put("cfg:port", "8080");

    /* Read */
    const char *v = kv_get("user:002");
    printf("\n[GET] user:002 = %s\n", v ? v : "(not found)");

    /* Update */
    printf("[PUT] user:002 = Robert (update)\n");
    kv_put("user:002", "Robert");

    /* Delete */
    printf("[DEL] user:001\n");
    kv_delete("user:001");

    v = kv_get("user:001");
    printf("[GET] user:001 = %s (should be null)\n", v ? v : "(deleted)");

    /* Force flush to SSTable by adding more entries */
    for (int i = 4; i <= 12; i++) {
        char k[64], val[64];
        snprintf(k, 64, "user:%03d", i);
        snprintf(val, 64, "User%d", i);
        kv_put(k, val);
    }

    /* Scan */
    kv_scan("user:");
    kv_scan("cfg:");

    kv_close();
    printf("\nDatabase files in: %s/\n", DB_DIR);
    return 0;
}
