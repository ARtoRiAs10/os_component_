CC=gcc
CFLAGS=-Wall -Wextra -O2
TARGET=sniffer

all: $(TARGET)

$(TARGET): src/sniffer.c
	$(CC) $(CFLAGS) -o $@ $<

clean:
	rm -f $(TARGET)
