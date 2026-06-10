# 11 – WebAssembly Standalone Runtime

A from-scratch WASM interpreter with WASI support.

## Build & Run
```bash
gcc -O2 -o wasm_runtime src/wasm_runtime.c

# Run built-in hello world (no .wasm file needed)
./wasm_runtime

# Run an external .wasm file
./wasm_runtime program.wasm
```

## Create test WASM files
```bash
# Install wabt (WebAssembly Binary Toolkit)
sudo apt install wabt

# Write WAT (text format), compile to binary
cat > hello.wat << 'WAT'
(module
  (import "wasi_snapshot_preview1" "fd_write"
    (func $fd_write (param i32 i32 i32 i32)(result i32)))
  (memory 1)
  (data (i32.const 0) "Hello!\n")
  (func (export "_start")
    (i32.store (i32.const 100) (i32.const 0))
    (i32.store (i32.const 104) (i32.const 7))
    (call $fd_write (i32.const 1)(i32.const 100)(i32.const 1)(i32.const 108))
    drop)
)
WAT
wat2wasm hello.wat -o hello.wasm
./wasm_runtime hello.wasm
```

## Implemented
- Full WASM binary format parser (all sections)
- Bytecode interpreter: i32 arithmetic, comparisons, locals, globals, memory
- WASI: `fd_write`, `fd_read`, `proc_exit`, `environ_sizes_get`, `args_sizes_get`
- Linear memory, data segments
- Function calls and imports
