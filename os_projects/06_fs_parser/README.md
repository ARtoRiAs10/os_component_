# 06 – FAT32 / Ext2 File System Parser

Reads raw disk images and parses the on-disk structures manually.

## Build
```bash
gcc -O2 -o fs_parser src/fs_parser.c
```

## Create test images and run
```bash
# FAT32
mkdosfs -F 32 -C fat32.img 16384
sudo mount -o loop fat32.img /mnt
sudo cp /etc/hostname /mnt/
sudo umount /mnt
./fs_parser fat32 fat32.img

# Ext2
mke2fs -b 1024 ext2.img 16384
sudo mount -o loop ext2.img /mnt
echo "hello" | sudo tee /mnt/test.txt
sudo umount /mnt
./fs_parser ext2 ext2.img
```

## What it parses
**FAT32**: BPB header, FAT table chain, directory entries, recursive dir traversal  
**Ext2**: Superblock, Group Descriptors, Inode Table, Directory entries, recursive traversal
