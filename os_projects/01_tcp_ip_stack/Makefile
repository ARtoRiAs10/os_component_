CC=gcc
CFLAGS=-Wall -Wextra -O2
TARGET=tcpip_stack

all: $(TARGET)

$(TARGET): src/main.c
	$(CC) $(CFLAGS) -o $@ $< -lpthread

clean:
	rm -f $(TARGET)
