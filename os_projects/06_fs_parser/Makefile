CC=gcc
CFLAGS=-Wall -Wextra -Werror -O2 -D_FORTIFY_SOURCE=2 -fstack-protector-strong
TARGET=fs_parser

all: $(TARGET)

$(TARGET): src/fs_parser.c
	$(CC) $(CFLAGS) -o $@ $<

test-fat32: $(TARGET)
	mkdosfs -F 32 -C /tmp/fat32_test.img 16384
	sudo mount -o loop /tmp/fat32_test.img /tmp/fat32mnt 2>/dev/null || \
	  (mkdir -p /tmp/fat32mnt && sudo mount -o loop /tmp/fat32_test.img /tmp/fat32mnt)
	echo "Hello FAT32" | sudo tee /tmp/fat32mnt/hello.txt
	sudo umount /tmp/fat32mnt
	./$(TARGET) fat32 /tmp/fat32_test.img

test-ext2: $(TARGET)
	mke2fs -b 1024 /tmp/ext2_test.img 16384
	./$(TARGET) ext2 /tmp/ext2_test.img

clean:
	rm -f $(TARGET)
