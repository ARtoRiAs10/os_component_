CC=gcc
CFLAGS=-Wall -Wextra -Werror -O2 -D_FORTIFY_SOURCE=2 -fstack-protector-strong
TARGET=scheduler

all: $(TARGET)

$(TARGET): src/scheduler.c
	$(CC) $(CFLAGS) -o $@ $<

clean:
	rm -f $(TARGET)
