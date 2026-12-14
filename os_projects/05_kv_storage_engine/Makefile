CC=gcc
CFLAGS=-Wall -Wextra -Werror -O2 -D_FORTIFY_SOURCE=2 -fstack-protector-strong
TARGET=kvstore

all: $(TARGET)

$(TARGET): src/kvstore.c
	$(CC) $(CFLAGS) -o $@ $<

clean:
	rm -rf $(TARGET) kvdb/
