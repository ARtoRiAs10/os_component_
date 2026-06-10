CC=gcc
CFLAGS=-Wall -Wextra -O2
TARGET=hypervisor

all: $(TARGET)

$(TARGET): src/hypervisor.c
	$(CC) $(CFLAGS) -o $@ $<

check:
	@ls -la /dev/kvm || echo "KVM not available"
	@cat /proc/cpuinfo | grep -E "vmx|svm" | head -1 || echo "No VT-x/AMD-V"

clean:
	rm -f $(TARGET)
