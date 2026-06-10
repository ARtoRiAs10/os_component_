CC=gcc
CFLAGS=-Wall -Wextra -O2
TARGET=kvstore

all: $(TARGET)

$(TARGET): src/kvstore.c
	$(CC) $(CFLAGS) -o $@ $<

clean:
	rm -rf $(TARGET) kvdb/
