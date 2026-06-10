CC=gcc
CFLAGS=-Wall -Wextra -O2
TARGET=scheduler

all: $(TARGET)

$(TARGET): src/scheduler.c
	$(CC) $(CFLAGS) -o $@ $<

clean:
	rm -f $(TARGET)
