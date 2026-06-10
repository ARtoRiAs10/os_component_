CC=clang
BPF_CFLAGS=-O2 -target bpf -D__TARGET_ARCH_x86
INCLUDES=-I/usr/include/bpf -I/usr/include/x86_64-linux-gnu
TARGET=firewall.bpf.o

all: $(TARGET)

$(TARGET): src/firewall.bpf.c
	$(CC) $(BPF_CFLAGS) $(INCLUDES) -c $< -o $@

clean:
	rm -f $(TARGET)
