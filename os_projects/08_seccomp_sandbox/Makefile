CC=gcc
CFLAGS=-Wall -Wextra -O2
TARGET=sandbox

all: $(TARGET)

$(TARGET): src/sandbox.c
	$(CC) $(CFLAGS) -o $@ $<

test: $(TARGET)
	@echo "=== Test 1: ls /tmp (should work) ==="
	./$(TARGET) /bin/ls /tmp
	@echo ""
	@echo "=== Test 2: cat /etc/hostname (should work) ==="
	./$(TARGET) /bin/cat /etc/hostname
	@echo ""
	@echo "=== Test 3: ping (should be KILLED - no socket) ==="
	-./$(TARGET) /bin/ping -c1 127.0.0.1 2>&1 || true

clean:
	rm -f $(TARGET)
