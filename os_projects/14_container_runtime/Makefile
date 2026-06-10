CC=gcc
CFLAGS=-Wall -Wextra -O2
TARGET=container

all: $(TARGET)

$(TARGET): src/container.c
	$(CC) $(CFLAGS) -o $@ $<

rootfs:
	bash scripts/make_rootfs.sh /tmp/myroot

test: $(TARGET) rootfs
	sudo ./$(TARGET) run /tmp/myroot /bin/sh -c 'echo "Hello from container!"; id; hostname; ps aux'

test-limits: $(TARGET) rootfs
	sudo ./$(TARGET) run --mem 64m --cpu 50 --name mybox /tmp/myroot /bin/sh

clean:
	rm -f $(TARGET)
