/*
 * FAT32 / Ext2 File System Parser
 * Reads raw disk images byte-by-byte.
 * Parses Superblock, Inodes, Directory entries, and file content.
 *
 * Build:  gcc -O2 -o fs_parser src/fs_parser.c
 * Usage:  ./fs_parser fat32  disk.img
 *         ./fs_parser ext2   disk.img
 *
 * Create test images:
 *   dd if=/dev/zero bs=1M count=16 | mkfs.fat -F 32 /dev/stdin  > fat32.img  (via loop)
 *   mkdosfs -F 32 -C fat32.img 16384   (requires dosfstools)
 *   mke2fs -b 1024 ext2.img 16384      (requires e2fsprogs)
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <ctype.h>

static size_t must_read(void *ptr, size_t size, size_t nmemb, FILE *f) {
    size_t got = fread(ptr, size, nmemb, f);
    if (got != nmemb) {
        fprintf(stderr, "error: short read (%zu of %zu items)\n", got, nmemb);
        exit(1);
    }
    return got;
}


/* ──────────────────────────────────────────────── FAT32 ───── */
#pragma pack(push, 1)

typedef struct {
    uint8_t  jmp[3];
    char     oem[8];
    uint16_t bytes_per_sector;
    uint8_t  sectors_per_cluster;
    uint16_t reserved_sectors;
    uint8_t  num_fats;
    uint16_t root_entry_count;   /* 0 for FAT32 */
    uint16_t total_sectors_16;
    uint8_t  media_type;
    uint16_t fat_size_16;        /* 0 for FAT32 */
    uint16_t sectors_per_track;
    uint16_t num_heads;
    uint32_t hidden_sectors;
    uint32_t total_sectors_32;
    /* FAT32 extended */
    uint32_t fat_size_32;
    uint16_t ext_flags;
    uint16_t fs_version;
    uint32_t root_cluster;
    uint16_t fs_info;
    uint16_t backup_boot;
    uint8_t  reserved[12];
    uint8_t  drive_num;
    uint8_t  reserved1;
    uint8_t  boot_sig;
    uint32_t volume_id;
    char     volume_label[11];
    char     fs_type[8];         /* "FAT32   " */
} FAT32_BPB;

typedef struct {
    char     name[8];
    char     ext[3];
    uint8_t  attr;
    uint8_t  nt_reserved;
    uint8_t  crt_time_tenth;
    uint16_t crt_time;
    uint16_t crt_date;
    uint16_t acc_date;
    uint16_t cluster_hi;
    uint16_t wrt_time;
    uint16_t wrt_date;
    uint16_t cluster_lo;
    uint32_t file_size;
} FAT32_DirEntry;

#define FAT32_ATTR_DIR    0x10
#define FAT32_ATTR_VOLUME 0x08
#define FAT32_EOC         0x0FFFFFF8

/* ──────────────────────────────────────────────── EXT2 ──────── */

#define EXT2_MAGIC       0xEF53
#define EXT2_ROOT_INODE  2

typedef struct {
    uint32_t s_inodes_count;
    uint32_t s_blocks_count;
    uint32_t s_r_blocks_count;
    uint32_t s_free_blocks_count;
    uint32_t s_free_inodes_count;
    uint32_t s_first_data_block;
    uint32_t s_log_block_size;     /* block_size = 1024 << s_log_block_size */
    uint32_t s_log_frag_size;
    uint32_t s_blocks_per_group;
    uint32_t s_frags_per_group;
    uint32_t s_inodes_per_group;
    uint32_t s_mtime, s_wtime;
    uint16_t s_mnt_count, s_max_mnt_count;
    uint16_t s_magic;             /* 0xEF53 */
    uint16_t s_state;
    uint16_t s_errors;
    uint16_t s_minor_rev_level;
    uint32_t s_lastcheck, s_checkinterval;
    uint32_t s_creator_os;
    uint32_t s_rev_level;
    uint16_t s_def_resuid, s_def_resgid;
    /* Rev 1+ */
    uint32_t s_first_ino;
    uint16_t s_inode_size;
    /* ... more fields ... */
    uint8_t  _pad[940];
} Ext2_SuperBlock;

typedef struct {
    uint32_t bg_block_bitmap;
    uint32_t bg_inode_bitmap;
    uint32_t bg_inode_table;
    uint16_t bg_free_blocks_count;
    uint16_t bg_free_inodes_count;
    uint16_t bg_used_dirs_count;
    uint16_t bg_pad;
    uint8_t  bg_reserved[12];
} Ext2_GroupDesc;

typedef struct {
    uint16_t i_mode;
    uint16_t i_uid;
    uint32_t i_size;
    uint32_t i_atime, i_ctime, i_mtime, i_dtime;
    uint16_t i_gid;
    uint16_t i_links_count;
    uint32_t i_blocks;
    uint32_t i_flags;
    uint32_t i_osd1;
    uint32_t i_block[15];   /* 12 direct + 1 indirect + 1 dbl + 1 trpl */
    uint32_t i_generation;
    uint32_t i_file_acl, i_dir_acl;
    uint32_t i_faddr;
    uint8_t  i_osd2[12];
} Ext2_Inode;

typedef struct {
    uint32_t inode;
    uint16_t rec_len;
    uint8_t  name_len;
    uint8_t  file_type;
    char     name[255];
} Ext2_DirEntry;

#pragma pack(pop)

/* ──────────────────────────── FAT32 Parser ─────────────────── */

static uint32_t fat32_next_cluster(FILE *f, FAT32_BPB *bpb, uint32_t cluster) {
    uint32_t fat_offset = cluster * 4;
    uint32_t fat_sector = bpb->reserved_sectors + (fat_offset / bpb->bytes_per_sector);
    uint32_t ent_offset = fat_offset % bpb->bytes_per_sector;
    fseek(f, (long)fat_sector * bpb->bytes_per_sector + ent_offset, SEEK_SET);
    uint32_t val; must_read(&val, 4, 1, f);
    return val & 0x0FFFFFFF;
}

static uint32_t fat32_cluster_to_lba(FAT32_BPB *bpb, uint32_t cluster) {
    uint32_t fat_sz  = bpb->fat_size_32;
    uint32_t root_dir_sectors = 0;
    uint32_t first_data = bpb->reserved_sectors + bpb->num_fats * fat_sz + root_dir_sectors;
    return first_data + (cluster - 2) * bpb->sectors_per_cluster;
}

static void fat32_read_cluster(FILE *f, FAT32_BPB *bpb, uint32_t cluster, uint8_t *buf) {
    uint32_t lba = fat32_cluster_to_lba(bpb, cluster);
    uint32_t sz  = bpb->bytes_per_sector * bpb->sectors_per_cluster;
    fseek(f, (long)lba * bpb->bytes_per_sector, SEEK_SET);
    must_read(buf, sz, 1, f);
}

static void fat32_print_name(FAT32_DirEntry *d) {
    for (int i = 0; i < 8 && d->name[i] != ' '; i++) putchar(d->name[i]);
    if (d->ext[0] != ' ') {
        putchar('.');
        for (int i = 0; i < 3 && d->ext[i] != ' '; i++) putchar(d->ext[i]);
    }
}

static void fat32_list_dir(FILE *f, FAT32_BPB *bpb, uint32_t cluster, int depth) {
    uint8_t *buf = malloc(bpb->bytes_per_sector * bpb->sectors_per_cluster);
    while (cluster < 0x0FFFFFF8) {
        fat32_read_cluster(f, bpb, cluster, buf);
        int entries = (bpb->bytes_per_sector * bpb->sectors_per_cluster)
                      / sizeof(FAT32_DirEntry);
        FAT32_DirEntry *dir = (FAT32_DirEntry*)buf;
        for (int i = 0; i < entries; i++) {
            if ((uint8_t)dir[i].name[0] == 0x00) goto done;
            if ((uint8_t)dir[i].name[0] == 0xE5) continue;  /* deleted */
            if (dir[i].attr == 0x0F) continue;               /* LFN entry */
            if (dir[i].attr & FAT32_ATTR_VOLUME) continue;

            for (int d = 0; d < depth; d++) printf("  ");
            if (dir[i].attr & FAT32_ATTR_DIR) {
                printf("[DIR] "); fat32_print_name(&dir[i]); printf("/\n");
                uint32_t sub = ((uint32_t)dir[i].cluster_hi << 16) | dir[i].cluster_lo;
                if (sub != 0 && sub != cluster)
                    fat32_list_dir(f, bpb, sub, depth+1);
            } else {
                printf("[FILE] "); fat32_print_name(&dir[i]);
                printf("  (%u bytes)\n", dir[i].file_size);
            }
        }
        cluster = fat32_next_cluster(f, bpb, cluster);
    }
done:
    free(buf);
}

static void parse_fat32(const char *path) {
    printf("\n╔═══════════════════════════════╗\n");
    printf("║  FAT32 File System Parser     ║\n");
    printf("╚═══════════════════════════════╝\n");
    FILE *f = fopen(path, "rb");
    if (!f) { perror("fopen fat32"); return; }

    FAT32_BPB bpb;
    must_read(&bpb, sizeof(bpb), 1, f);

    printf("OEM: %.8s\n", bpb.oem);
    printf("Bytes/sector: %u  Sectors/cluster: %u\n",
           bpb.bytes_per_sector, bpb.sectors_per_cluster);
    printf("Reserved sectors: %u  FATs: %u  FAT size: %u\n",
           bpb.reserved_sectors, bpb.num_fats, bpb.fat_size_32);
    printf("Root cluster: %u\n", bpb.root_cluster);
    printf("Volume label: %.11s\n", bpb.volume_label);
    printf("FS type: %.8s\n\n", bpb.fs_type);

    printf("Directory tree:\n");
    fat32_list_dir(f, &bpb, bpb.root_cluster, 0);
    fclose(f);
}

/* ──────────────────────────── EXT2 Parser ──────────────────── */

static void ext2_read_inode(FILE *f, uint32_t block_size, Ext2_GroupDesc *gd,
                            uint32_t inode_num, uint16_t inode_size, Ext2_Inode *out) {
    uint32_t idx = inode_num - 1;
    uint32_t inode_table_block = gd->bg_inode_table;
    uint64_t offset = (uint64_t)inode_table_block * block_size + (uint64_t)idx * inode_size;
    fseek(f, (long)offset, SEEK_SET);
    must_read(out, sizeof(Ext2_Inode), 1, f);
}

static void ext2_list_dir(FILE *f, uint32_t block_size, Ext2_GroupDesc *gd,
                          uint32_t inode_num, uint16_t inode_size, int depth) {
    Ext2_Inode inode;
    ext2_read_inode(f, block_size, gd, inode_num, inode_size, &inode);
    if (!(inode.i_mode & 0x4000)) { /* not a directory */ return; }

    uint8_t *blk = malloc(block_size);
    /* Read first direct block */
    if (inode.i_block[0] == 0) { free(blk); return; }
    fseek(f, (long)inode.i_block[0] * block_size, SEEK_SET);
    must_read(blk, block_size, 1, f);

    uint32_t offset = 0;
    while (offset < block_size) {
        Ext2_DirEntry *d = (Ext2_DirEntry*)(blk + offset);
        if (d->inode == 0 || d->rec_len == 0) break;

        char name[256] = {0};
        memcpy(name, d->name, d->name_len);

        if (strcmp(name, ".") != 0 && strcmp(name, "..") != 0) {
            for (int i = 0; i < depth; i++) printf("  ");
            if (d->file_type == 2) {
                printf("[DIR] %s/\n", name);
                ext2_list_dir(f, block_size, gd, d->inode, inode_size, depth+1);
            } else {
                Ext2_Inode fi;
                ext2_read_inode(f, block_size, gd, d->inode, inode_size, &fi);
                printf("[FILE] %s  (%u bytes)\n", name, fi.i_size);
            }
        }
        offset += d->rec_len;
    }
    free(blk);
}

static void parse_ext2(const char *path) {
    printf("\n╔═══════════════════════════════╗\n");
    printf("║  Ext2 File System Parser      ║\n");
    printf("╚═══════════════════════════════╝\n");
    FILE *f = fopen(path, "rb");
    if (!f) { perror("fopen ext2"); return; }

    /* Superblock at offset 1024 */
    Ext2_SuperBlock sb;
    fseek(f, 1024, SEEK_SET);
    must_read(&sb, sizeof(sb), 1, f);

    if (sb.s_magic != EXT2_MAGIC) {
        printf("Not a valid Ext2 image (magic=0x%04x, expected 0x%04x)\n",
               sb.s_magic, EXT2_MAGIC);
        fclose(f); return;
    }

    uint32_t block_size = 1024u << sb.s_log_block_size;
    uint16_t inode_size = (sb.s_rev_level >= 1) ? sb.s_inode_size : 128;

    printf("Inodes: %u  Blocks: %u  Free blocks: %u  Free inodes: %u\n",
           sb.s_inodes_count, sb.s_blocks_count,
           sb.s_free_blocks_count, sb.s_free_inodes_count);
    printf("Block size: %u bytes  Inode size: %u bytes\n", block_size, inode_size);
    printf("Blocks/group: %u  Inodes/group: %u\n",
           sb.s_blocks_per_group, sb.s_inodes_per_group);
    printf("First data block: %u  First inode: %u\n\n",
           sb.s_first_data_block, sb.s_first_ino);

    /* Group descriptor at block 1 (or 2 for 1K blocks) */
    uint32_t gd_block = (block_size == 1024) ? 2 : 1;
    Ext2_GroupDesc gd;
    fseek(f, (long)gd_block * block_size, SEEK_SET);
    must_read(&gd, sizeof(gd), 1, f);

    printf("Group 0: inode_table=%u  free_blocks=%u  free_inodes=%u\n\n",
           gd.bg_inode_table, gd.bg_free_blocks_count, gd.bg_free_inodes_count);

    printf("Directory tree (from root inode %d):\n", EXT2_ROOT_INODE);
    ext2_list_dir(f, block_size, &gd, EXT2_ROOT_INODE, inode_size, 0);

    fclose(f);
}

int main(int argc, char *argv[]) {
    printf("╔═══════════════════════════════════════╗\n");
    printf("║  FAT32 / Ext2 File System Parser      ║\n");
    printf("╚═══════════════════════════════════════╝\n");

    if (argc < 3) {
        printf("Usage: %s [fat32|ext2] <disk.img>\n\n", argv[0]);
        printf("Create test images:\n");
        printf("  FAT32: mkdosfs -F 32 -C fat32.img 16384\n");
        printf("  Ext2:  mke2fs -b 1024 ext2.img 16384\n");
        printf("  Then:  sudo mount -o loop fat32.img /mnt && cp files /mnt && sudo umount /mnt\n");
        return 1;
    }

    if (strcmp(argv[1], "fat32") == 0) parse_fat32(argv[2]);
    else if (strcmp(argv[1], "ext2") == 0) parse_ext2(argv[2]);
    else { printf("Unknown fs type: %s (use fat32 or ext2)\n", argv[1]); return 1; }

    return 0;
}
