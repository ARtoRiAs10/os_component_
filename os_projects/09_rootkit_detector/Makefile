CC=gcc
CFLAGS=-Wall -Wextra -O2
TARGET=detector

all: $(TARGET)

$(TARGET): src/detector.c
	$(CC) $(CFLAGS) -o $@ $<

clean:
	rm -f $(TARGET)
