CC=gcc
CFLAGS=-Wall -Wextra -Werror -O2 -D_FORTIFY_SOURCE=2 -fstack-protector-strong
TARGET=sniffer

all: $(TARGET)

$(TARGET): src/sniffer.c
	$(CC) $(CFLAGS) -o $@ $<

clean:
	rm -f $(TARGET)
