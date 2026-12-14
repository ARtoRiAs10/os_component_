CC=gcc
CFLAGS=-Wall -Wextra -Werror -O2 -D_FORTIFY_SOURCE=2 -fstack-protector-strong
TARGET=detector

all: $(TARGET)

$(TARGET): src/detector.c
	$(CC) $(CFLAGS) -o $@ $<

clean:
	rm -f $(TARGET)
