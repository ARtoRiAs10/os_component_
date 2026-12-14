CC=gcc
CFLAGS=-Wall -Wextra -Werror -O2 -D_FORTIFY_SOURCE=2 -fstack-protector-strong
TARGET=wasm_runtime

all: $(TARGET)

$(TARGET): src/wasm_runtime.c
	$(CC) $(CFLAGS) -o $@ $<

test: $(TARGET)
	@echo "=== Built-in Hello World test ==="
	./$(TARGET)
	@echo ""
	@if command -v wat2wasm >/dev/null 2>&1; then \
	  echo '(module (import "wasi_snapshot_preview1" "fd_write" (func (param i32 i32 i32 i32)(result i32))) (memory 1) (data (i32.const 0) "Hello from .wat file!\n") (func (export "_start") (i32.store (i32.const 40)(i32.const 0)) (i32.store (i32.const 44)(i32.const 22)) (call 0 (i32.const 1)(i32.const 40)(i32.const 1)(i32.const 48)) drop) )' > /tmp/test.wat; \
	  wat2wasm /tmp/test.wat -o /tmp/test.wasm; \
	  echo "=== .wat compiled test ==="; \
	  ./$(TARGET) /tmp/test.wasm; \
	fi

clean:
	rm -f $(TARGET)
