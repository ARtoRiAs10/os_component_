CC=gcc
CFLAGS=-Wall -Wextra -Werror -O2 -D_FORTIFY_SOURCE=2 -fstack-protector-strong
TARGET=tcpip_stack

all: $(TARGET)

$(TARGET): src/main.c
	$(CC) $(CFLAGS) -o $@ $< -lpthread

clean:
	rm -f $(TARGET)
