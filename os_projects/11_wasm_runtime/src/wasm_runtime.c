/*
 * WebAssembly (WASM) Standalone Runtime
 * Parses and executes WASM binary modules directly.
 * Implements:
 *   - WASM binary format parser (magic, sections)
 *   - Type section, Function section, Export section
 *   - Code section: bytecode interpreter
 *   - Basic WASI stubs (fd_write → stdout, proc_exit)
 *   - Linear memory management
 *   - Value stack interpreter for i32/i64 ops
 *
 * Build:  gcc -O2 -o wasm_runtime src/wasm_runtime.c
 * Run:    ./wasm_runtime hello.wasm
 *
 * To generate test .wasm files:
 *   wat2wasm hello.wat -o hello.wasm    (from wabt)
 *   OR use the built-in synthetic test module
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stdarg.h>
#include <assert.h>
#include <errno.h>

static size_t must_read(void *ptr, size_t size, size_t nmemb, FILE *f) {
    size_t got = fread(ptr, size, nmemb, f);
    if (got != nmemb) {
        fprintf(stderr, "error: short read (%zu of %zu items)\n", got, nmemb);
        exit(1);
    }
    return got;
}


/* ─── Limits ─────────────────────────────────────────────────── */
#define MAX_TYPES       64
#define MAX_FUNCS       256
#define MAX_EXPORTS     64
#define MAX_IMPORTS     64
#define MAX_LOCALS      64
#define STACK_SIZE      1024
#define CALL_STACK_SIZE 256
#define MEMORY_PAGES    4        /* 4 * 64KB = 256KB */
#define PAGE_SIZE       65536

/* ─── WASM Opcodes ───────────────────────────────────────────── */
#define OP_UNREACHABLE  0x00
#define OP_NOP          0x01
#define OP_BLOCK        0x02
#define OP_LOOP         0x03
#define OP_IF           0x04
#define OP_ELSE         0x05
#define OP_END          0x0B
#define OP_BR           0x0C
#define OP_BR_IF        0x0D
#define OP_RETURN       0x0F
#define OP_CALL         0x10
#define OP_CALL_INDIRECT 0x11
#define OP_DROP         0x1A
#define OP_SELECT       0x1B
#define OP_LOCAL_GET    0x20
#define OP_LOCAL_SET    0x21
#define OP_LOCAL_TEE    0x22
#define OP_GLOBAL_GET   0x23
#define OP_GLOBAL_SET   0x24
#define OP_I32_LOAD     0x28
#define OP_I32_STORE    0x36
#define OP_MEMORY_SIZE  0x3F
#define OP_MEMORY_GROW  0x40
#define OP_I32_CONST    0x41
#define OP_I64_CONST    0x42
#define OP_I32_EQZ      0x45
#define OP_I32_EQ       0x46
#define OP_I32_NE       0x47
#define OP_I32_LT_S     0x48
#define OP_I32_LT_U     0x49
#define OP_I32_GT_S     0x4A
#define OP_I32_GT_U     0x4B
#define OP_I32_LE_S     0x4C
#define OP_I32_GE_S     0x4E
#define OP_I32_CLZ      0x67
#define OP_I32_CTZ      0x68
#define OP_I32_ADD      0x6A
#define OP_I32_SUB      0x6B
#define OP_I32_MUL      0x6C
#define OP_I32_DIV_S    0x6D
#define OP_I32_DIV_U    0x6E
#define OP_I32_REM_S    0x6F
#define OP_I32_REM_U    0x70
#define OP_I32_AND      0x71
#define OP_I32_OR       0x72
#define OP_I32_XOR      0x73
#define OP_I32_SHL      0x74
#define OP_I32_SHR_S    0x75
#define OP_I32_SHR_U    0x76

/* WASM value types */
#define VALTYPE_I32     0x7F
#define VALTYPE_I64     0x7E
#define VALTYPE_F32     0x7D
#define VALTYPE_F64     0x7C

/* Section IDs */
#define SEC_CUSTOM      0
#define SEC_TYPE        1
#define SEC_IMPORT      2
#define SEC_FUNCTION    3
#define SEC_TABLE       4
#define SEC_MEMORY      5
#define SEC_GLOBAL      6
#define SEC_EXPORT      7
#define SEC_START       8
#define SEC_ELEMENT     9
#define SEC_CODE        10
#define SEC_DATA        11

/* ─── Data Structures ────────────────────────────────────────── */
typedef union {
    int32_t  i32;
    int64_t  i64;
    float    f32;
    double   f64;
    uint64_t raw;
} WasmVal;

typedef struct {
    uint8_t  param_count;
    uint8_t  param_types[16];
    uint8_t  result_count;
    uint8_t  result_types[4];
} WasmType;

typedef struct {
    uint32_t type_idx;
    uint32_t code_offset;   /* offset into module bytes */
    uint32_t code_size;
    uint8_t  local_count;
    uint8_t  local_types[MAX_LOCALS];
    uint32_t local_start;   /* byte offset to actual instructions */
} WasmFunc;

typedef struct {
    char     name[64];
    uint8_t  kind;          /* 0=func, 1=table, 2=mem, 3=global */
    uint32_t index;
} WasmExport;

typedef struct {
    char     mod[32];
    char     name[64];
    uint8_t  kind;
    uint32_t type_idx;
    uint32_t func_idx;      /* assigned index */
} WasmImport;

typedef struct {
    /* Parsed module */
    uint8_t     *bytes;
    uint32_t     size;

    WasmType     types[MAX_TYPES];
    int          type_count;

    WasmFunc     funcs[MAX_FUNCS];
    int          func_count;
    int          import_func_count;  /* funcs[0..import_func_count-1] are imports */

    WasmExport   exports[MAX_EXPORTS];
    int          export_count;

    WasmImport   imports[MAX_IMPORTS];
    int          import_count;

    /* Linear memory */
    uint8_t     *memory;
    uint32_t     mem_pages;

    /* Value stack */
    WasmVal      vstack[STACK_SIZE];
    int          vstop;

    /* Call stack */
    struct {
        uint32_t  func_idx;
        uint32_t  pc;            /* byte offset in module */
        int       vstack_base;
        WasmVal   locals[MAX_LOCALS];
    } cstack[CALL_STACK_SIZE];
    int ctop;

    /* Global variables */
    WasmVal  globals[32];
    int      global_count;

} WasmModule;

/* ─── Decoder helpers ────────────────────────────────────────── */
static uint32_t read_leb128u(const uint8_t *p, uint32_t *consumed) {
    uint32_t result = 0; int shift = 0; uint32_t n = 0;
    while (1) {
        uint8_t b = p[n++];
        result |= (uint32_t)(b & 0x7F) << shift;
        shift += 7;
        if (!(b & 0x80)) break;
        if (shift >= 35) break;
    }
    if (consumed) *consumed = n;
    return result;
}

static int32_t read_leb128s(const uint8_t *p, uint32_t *consumed) {
    int64_t result = 0; int shift = 0; uint32_t n = 0;
    uint8_t b;
    do {
        b = p[n++];
        result |= (int64_t)(b & 0x7F) << shift;
        shift += 7;
    } while (b & 0x80);
    if (shift < 32 && (b & 0x40)) result |= -(1LL << shift);
    if (consumed) *consumed = n;
    return (int32_t)result;
}

/* ─── Stack ops ──────────────────────────────────────────────── */
static void push_i32(WasmModule *m, int32_t v) {
    if (m->vstop >= STACK_SIZE) { fprintf(stderr,"stack overflow\n"); exit(1); }
    m->vstack[m->vstop++].i32 = v;
}
static int32_t pop_i32(WasmModule *m) {
    if (m->vstop <= 0) { fprintf(stderr,"stack underflow\n"); exit(1); }
    return m->vstack[--m->vstop].i32;
}
static void push_val(WasmModule *m, WasmVal v) {
    if (m->vstop >= STACK_SIZE) { fprintf(stderr,"stack overflow\n"); exit(1); }
    m->vstack[m->vstop++] = v;
}
static WasmVal pop_val(WasmModule *m) {
    if (m->vstop <= 0) { fprintf(stderr,"stack underflow\n"); exit(1); }
    return m->vstack[--m->vstop];
}

/* ─── WASI Imports ───────────────────────────────────────────── */
/* fd_write(fd, iovs_ptr, iovs_len, nwritten_ptr) → errno */
static int32_t wasi_fd_write(WasmModule *m, int32_t fd, int32_t iovs_ptr,
                              int32_t iovs_len, int32_t nwritten_ptr) {
    int32_t total = 0;
    for (int i = 0; i < iovs_len; i++) {
        int32_t base = *(int32_t*)(m->memory + iovs_ptr + i*8);
        int32_t len  = *(int32_t*)(m->memory + iovs_ptr + i*8 + 4);
        if (base + len > (int32_t)(m->mem_pages * PAGE_SIZE)) break;
        if (fd == 1 || fd == 2)
            fwrite(m->memory + base, 1, len, fd == 1 ? stdout : stderr);
        total += len;
    }
    if (nwritten_ptr)
        *(int32_t*)(m->memory + nwritten_ptr) = total;
    return 0; /* ESUCCESS */
}

/* fd_read(fd, iovs_ptr, iovs_len, nread_ptr) → errno */
static int32_t wasi_fd_read(WasmModule *m, int32_t fd, int32_t iovs_ptr,
                             int32_t iovs_len, int32_t nread_ptr) {
    int32_t total = 0;
    for (int i = 0; i < iovs_len; i++) {
        int32_t base = *(int32_t*)(m->memory + iovs_ptr + i*8);
        int32_t len  = *(int32_t*)(m->memory + iovs_ptr + i*8 + 4);
        if (fd == 0) {
            int n = (int)must_read(m->memory + base, 1, len, stdin);
            total += n;
        }
    }
    if (nread_ptr) *(int32_t*)(m->memory + nread_ptr) = total;
    return 0;
}

/* ─── Call imported function ─────────────────────────────────── */
static int call_import(WasmModule *m, int func_idx) {
    WasmImport *imp = &m->imports[func_idx];
    WasmType   *ty  = &m->types[imp->type_idx];

    /* Pop args in reverse */
    WasmVal args[8] = {0};
    for (int i = ty->param_count-1; i >= 0; i--)
        args[i] = pop_val(m);

    if (strcmp(imp->mod, "wasi_snapshot_preview1") == 0 ||
        strcmp(imp->mod, "wasi_unstable") == 0) {

        int32_t ret = 0;
        if (strcmp(imp->name, "fd_write") == 0)
            ret = wasi_fd_write(m, args[0].i32, args[1].i32, args[2].i32, args[3].i32);
        else if (strcmp(imp->name, "fd_read") == 0)
            ret = wasi_fd_read(m, args[0].i32, args[1].i32, args[2].i32, args[3].i32);
        else if (strcmp(imp->name, "proc_exit") == 0) {
            printf("[WASI] proc_exit(%d)\n", args[0].i32);
            exit(args[0].i32);
        } else if (strcmp(imp->name, "environ_sizes_get") == 0) {
            if (args[0].i32) *(int32_t*)(m->memory+args[0].i32) = 0;
            if (args[1].i32) *(int32_t*)(m->memory+args[1].i32) = 0;
            ret = 0;
        } else if (strcmp(imp->name, "environ_get") == 0) {
            ret = 0;
        } else if (strcmp(imp->name, "args_sizes_get") == 0) {
            if (args[0].i32) *(int32_t*)(m->memory+args[0].i32) = 0;
            if (args[1].i32) *(int32_t*)(m->memory+args[1].i32) = 0;
            ret = 0;
        } else if (strcmp(imp->name, "args_get") == 0) {
            ret = 0;
        } else if (strcmp(imp->name, "clock_time_get") == 0) {
            ret = 0;
        } else {
            fprintf(stderr, "[WASI] Unimplemented: %s.%s\n", imp->mod, imp->name);
            ret = 58; /* ENOSYS */
        }
        if (ty->result_count > 0) push_i32(m, ret);
        return 0;
    }
    fprintf(stderr, "[RT] Unknown import: %s.%s\n", imp->mod, imp->name);
    return -1;
}

/* ─── Bytecode Interpreter ───────────────────────────────────── */
/* Returns 0 = ok, 1 = return, -1 = error */
static int execute_func(WasmModule *m, uint32_t func_idx);

static int run_code(WasmModule *m, uint32_t func_idx) {
    WasmFunc *fn = &m->funcs[func_idx];
    uint32_t pc  = fn->local_start;   /* byte offset to first instruction */
    int vbase    = m->cstack[m->ctop-1].vstack_base;

    /* Initialize locals (params already on stack base, rest zero) */
    WasmVal *locs = m->cstack[m->ctop-1].locals;
    WasmType *ty  = &m->types[fn->type_idx];
    /* Copy param values from stack into locals */
    for (int i = 0; i < ty->param_count && i < MAX_LOCALS; i++)
        locs[i] = m->vstack[vbase + i];
    /* Zero remaining locals */
    for (int i = ty->param_count; i < fn->local_count + ty->param_count && i < MAX_LOCALS; i++)
        locs[i].raw = 0;
    /* Reset stack to vbase */
    m->vstop = vbase;

    uint32_t code_end = fn->code_offset + fn->code_size;

    while (pc < code_end) {
        uint8_t op = m->bytes[pc++];
        uint32_t n;

        switch (op) {
        case OP_NOP: break;
        case OP_UNREACHABLE:
            fprintf(stderr, "[RT] Trap: unreachable at pc=%u\n", pc-1);
            return -1;

        case OP_BLOCK:
        case OP_LOOP:
            /* Skip block type byte */
            pc++; break;

        case OP_IF: {
            pc++; /* skip type */
            int32_t cond = pop_i32(m);
            if (!cond) {
                /* Skip to matching ELSE or END */
                int depth = 1;
                while (pc < code_end && depth > 0) {
                    uint8_t b = m->bytes[pc++];
                    if (b == OP_BLOCK || b == OP_LOOP || b == OP_IF) depth++;
                    else if (b == OP_END) { depth--; }
                    else if (b == OP_ELSE && depth == 1) { break; }
                    /* skip leb args */
                    else if (b == OP_BR || b == OP_BR_IF || b == OP_CALL ||
                             b == OP_LOCAL_GET || b == OP_LOCAL_SET || b == OP_LOCAL_TEE ||
                             b == OP_GLOBAL_GET || b == OP_GLOBAL_SET) {
                        read_leb128u(m->bytes+pc, &n); pc += n;
                    } else if (b == OP_I32_CONST || b == OP_I64_CONST) {
                        read_leb128s(m->bytes+pc, &n); pc += n;
                    }
                }
            }
            break;
        }

        case OP_ELSE: {
            /* Skip to matching END */
            int depth = 1;
            while (pc < code_end && depth > 0) {
                uint8_t b = m->bytes[pc++];
                if (b == OP_BLOCK || b == OP_LOOP || b == OP_IF) depth++;
                else if (b == OP_END) depth--;
                else if (b == OP_BR || b == OP_BR_IF || b == OP_CALL ||
                         b == OP_LOCAL_GET || b == OP_LOCAL_SET || b == OP_LOCAL_TEE ||
                         b == OP_GLOBAL_GET || b == OP_GLOBAL_SET) {
                    read_leb128u(m->bytes+pc, &n); pc += n;
                } else if (b == OP_I32_CONST) {
                    read_leb128s(m->bytes+pc, &n); pc += n;
                }
            }
            break;
        }

        case OP_END:
            /* End of function or block */
            if (pc >= code_end) goto func_done;
            break;

        case OP_RETURN:
            goto func_done;

        case OP_BR:
        case OP_BR_IF: {
            read_leb128u(m->bytes+pc, &n); pc += n;
            if (op == OP_BR_IF) { if (!pop_i32(m)) break; }
            goto func_done; /* simplified: treat as return */
        }

        case OP_CALL: {
            uint32_t cidx = read_leb128u(m->bytes+pc, &n); pc += n;
            if (cidx < (uint32_t)m->import_func_count) {
                call_import(m, cidx);
            } else {
                execute_func(m, cidx);
            }
            break;
        }

        case OP_DROP: pop_val(m); break;

        case OP_SELECT: {
            int32_t cond = pop_i32(m);
            WasmVal v2   = pop_val(m);
            WasmVal v1   = pop_val(m);
            push_val(m, cond ? v1 : v2);
            break;
        }

        case OP_LOCAL_GET: {
            uint32_t idx = read_leb128u(m->bytes+pc, &n); pc += n;
            push_val(m, locs[idx]); break;
        }
        case OP_LOCAL_SET: {
            uint32_t idx = read_leb128u(m->bytes+pc, &n); pc += n;
            locs[idx] = pop_val(m); break;
        }
        case OP_LOCAL_TEE: {
            uint32_t idx = read_leb128u(m->bytes+pc, &n); pc += n;
            locs[idx] = m->vstack[m->vstop-1]; break;
        }

        case OP_GLOBAL_GET: {
            uint32_t idx = read_leb128u(m->bytes+pc, &n); pc += n;
            push_val(m, m->globals[idx]); break;
        }
        case OP_GLOBAL_SET: {
            uint32_t idx = read_leb128u(m->bytes+pc, &n); pc += n;
            m->globals[idx] = pop_val(m); break;
        }

        /* Memory */
        case OP_I32_LOAD: {
            /* skip align and offset hints */
            read_leb128u(m->bytes+pc, &n); pc += n;
            uint32_t off = read_leb128u(m->bytes+pc, &n); pc += n;
            uint32_t base2 = (uint32_t)pop_i32(m) + off;
            int32_t val = *(int32_t*)(m->memory + base2);
            push_i32(m, val); break;
        }
        case OP_I32_STORE: {
            read_leb128u(m->bytes+pc, &n); pc += n;
            uint32_t off = read_leb128u(m->bytes+pc, &n); pc += n;
            int32_t val  = pop_i32(m);
            uint32_t addr = (uint32_t)pop_i32(m) + off;
            *(int32_t*)(m->memory + addr) = val;
            break;
        }
        case OP_MEMORY_SIZE:
            pc++; /* reserved */
            push_i32(m, (int32_t)m->mem_pages); break;
        case OP_MEMORY_GROW:
            pc++; /* reserved */
            { int32_t delta = pop_i32(m); (void)delta; push_i32(m, (int32_t)m->mem_pages); break; }

        case OP_I32_CONST: {
            int32_t v = read_leb128s(m->bytes+pc, &n); pc += n;
            push_i32(m, v); break;
        }
        case OP_I64_CONST: {
            int32_t v = read_leb128s(m->bytes+pc, &n); pc += n;
            WasmVal wv; wv.i64 = v; push_val(m, wv); break;
        }

        /* i32 comparisons */
        case OP_I32_EQZ: push_i32(m, pop_i32(m) == 0 ? 1 : 0); break;
        case OP_I32_EQ:  { int32_t b=pop_i32(m),a=pop_i32(m); push_i32(m,a==b?1:0); break; }
        case OP_I32_NE:  { int32_t b=pop_i32(m),a=pop_i32(m); push_i32(m,a!=b?1:0); break; }
        case OP_I32_LT_S:{ int32_t b=pop_i32(m),a=pop_i32(m); push_i32(m,a< b?1:0); break; }
        case OP_I32_LT_U:{ uint32_t b=(uint32_t)pop_i32(m),a=(uint32_t)pop_i32(m); push_i32(m,a<b?1:0); break; }
        case OP_I32_GT_S:{ int32_t b=pop_i32(m),a=pop_i32(m); push_i32(m,a> b?1:0); break; }
        case OP_I32_GT_U:{ uint32_t b=(uint32_t)pop_i32(m),a=(uint32_t)pop_i32(m); push_i32(m,a>b?1:0); break; }
        case OP_I32_LE_S:{ int32_t b=pop_i32(m),a=pop_i32(m); push_i32(m,a<=b?1:0); break; }
        case OP_I32_GE_S:{ int32_t b=pop_i32(m),a=pop_i32(m); push_i32(m,a>=b?1:0); break; }

        /* i32 arithmetic */
        case OP_I32_ADD: { int32_t b=pop_i32(m),a=pop_i32(m); push_i32(m,a+b); break; }
        case OP_I32_SUB: { int32_t b=pop_i32(m),a=pop_i32(m); push_i32(m,a-b); break; }
        case OP_I32_MUL: { int32_t b=pop_i32(m),a=pop_i32(m); push_i32(m,a*b); break; }
        case OP_I32_DIV_S:{ int32_t b=pop_i32(m),a=pop_i32(m); push_i32(m,b?a/b:0); break; }
        case OP_I32_DIV_U:{ uint32_t b=(uint32_t)pop_i32(m),a=(uint32_t)pop_i32(m); push_i32(m,(int32_t)(b?a/b:0)); break; }
        case OP_I32_REM_S:{ int32_t b=pop_i32(m),a=pop_i32(m); push_i32(m,b?a%b:0); break; }
        case OP_I32_REM_U:{ uint32_t b=(uint32_t)pop_i32(m),a=(uint32_t)pop_i32(m); push_i32(m,(int32_t)(b?a%b:0)); break; }
        case OP_I32_AND: { int32_t b=pop_i32(m),a=pop_i32(m); push_i32(m,a&b); break; }
        case OP_I32_OR:  { int32_t b=pop_i32(m),a=pop_i32(m); push_i32(m,a|b); break; }
        case OP_I32_XOR: { int32_t b=pop_i32(m),a=pop_i32(m); push_i32(m,a^b); break; }
        case OP_I32_SHL: { int32_t b=pop_i32(m),a=pop_i32(m); push_i32(m,a<<(b&31)); break; }
        case OP_I32_SHR_S:{ int32_t b=pop_i32(m),a=pop_i32(m); push_i32(m,a>>(b&31)); break; }
        case OP_I32_SHR_U:{ uint32_t b=(uint32_t)pop_i32(m),a=(uint32_t)pop_i32(m); push_i32(m,(int32_t)(a>>(b&31))); break; }

        default:
            fprintf(stderr, "[RT] Unknown opcode 0x%02x at pc=%u\n", op, pc-1);
            return -1;
        }
    }

func_done:
    return 0;
}

static int execute_func(WasmModule *m, uint32_t func_idx) {
    if (m->ctop >= CALL_STACK_SIZE) {
        fprintf(stderr, "Call stack overflow\n"); return -1;
    }
    if (func_idx < (uint32_t)m->import_func_count)
        return call_import(m, func_idx);

    WasmFunc *fn = &m->funcs[func_idx];
    WasmType *ty = &m->types[fn->type_idx];

    m->cstack[m->ctop].func_idx    = func_idx;
    m->cstack[m->ctop].vstack_base = m->vstop - ty->param_count;
    m->ctop++;

    int ret = run_code(m, func_idx);

    m->ctop--;

    /* Keep return values on stack */
    (void)ret;
    return 0;
}

/* ─── WASM Binary Parser ─────────────────────────────────────── */
static int parse_wasm(WasmModule *m) {
    uint8_t *p = m->bytes;
    uint32_t pos = 0;

    /* Magic + version */
    if (m->size < 8) { fprintf(stderr, "File too small\n"); return -1; }
    if (memcmp(p, "\0asm", 4) != 0) { fprintf(stderr, "Not a WASM file\n"); return -1; }
    uint32_t ver = *(uint32_t*)(p+4);
    printf("[WASM] Magic OK, version %u\n", ver);
    pos = 8;

    while (pos < m->size) {
        uint8_t sec_id = p[pos++];
        uint32_t n;
        uint32_t sec_size = read_leb128u(p+pos, &n); pos += n;
        uint32_t sec_end  = pos + sec_size;

        switch (sec_id) {
        case SEC_TYPE: {
            uint32_t count = read_leb128u(p+pos, &n); pos += n;
            printf("[TYPE] %u function types\n", count);
            for (uint32_t i = 0; i < count && i < MAX_TYPES; i++) {
                pos++; /* 0x60 func type marker */
                WasmType *t = &m->types[m->type_count++];
                t->param_count = (uint8_t)read_leb128u(p+pos, &n); pos += n;
                for (int j = 0; j < t->param_count; j++) t->param_types[j] = p[pos++];
                t->result_count = (uint8_t)read_leb128u(p+pos, &n); pos += n;
                for (int j = 0; j < t->result_count; j++) t->result_types[j] = p[pos++];
            }
            break;
        }
        case SEC_IMPORT: {
            uint32_t count = read_leb128u(p+pos, &n); pos += n;
            printf("[IMPORT] %u imports\n", count);
            for (uint32_t i = 0; i < count && i < MAX_IMPORTS; i++) {
                WasmImport *imp = &m->imports[m->import_count];
                uint32_t mlen = read_leb128u(p+pos, &n); pos += n;
                memcpy(imp->mod, p+pos, mlen < 31 ? mlen : 31); pos += mlen;
                uint32_t nlen = read_leb128u(p+pos, &n); pos += n;
                memcpy(imp->name, p+pos, nlen < 63 ? nlen : 63); pos += nlen;
                imp->kind = p[pos++];
                if (imp->kind == 0) { /* function */
                    imp->type_idx = read_leb128u(p+pos, &n); pos += n;
                    imp->func_idx = m->func_count;
                    /* Create stub func entry */
                    m->funcs[m->func_count].type_idx = imp->type_idx;
                    m->funcs[m->func_count].code_offset = 0;
                    m->func_count++;
                    m->import_func_count++;
                    printf("  import func [%d]: %s.%s\n", m->import_count, imp->mod, imp->name);
                } else {
                    /* skip non-function imports */
                    read_leb128u(p+pos, &n); pos += n;
                }
                m->import_count++;
            }
            break;
        }
        case SEC_FUNCTION: {
            uint32_t count = read_leb128u(p+pos, &n); pos += n;
            printf("[FUNC] %u functions\n", count);
            for (uint32_t i = 0; i < count && m->func_count < MAX_FUNCS; i++) {
                m->funcs[m->func_count++].type_idx = read_leb128u(p+pos, &n); pos += n;
            }
            break;
        }
        case SEC_MEMORY: {
            uint32_t count = read_leb128u(p+pos, &n); pos += n;
            if (count > 0) {
                uint8_t flags = p[pos++];
                uint32_t init_pages = read_leb128u(p+pos, &n); pos += n;
                if (flags & 1) { read_leb128u(p+pos, &n); pos += n; } /* max */
                m->mem_pages = init_pages > MEMORY_PAGES ? MEMORY_PAGES : init_pages;
                if (m->mem_pages == 0) m->mem_pages = 1;
                printf("[MEMORY] %u pages (%u KB)\n", m->mem_pages, m->mem_pages * 64);
            }
            break;
        }
        case SEC_EXPORT: {
            uint32_t count = read_leb128u(p+pos, &n); pos += n;
            printf("[EXPORT] %u exports\n", count);
            for (uint32_t i = 0; i < count && i < MAX_EXPORTS; i++) {
                WasmExport *ex = &m->exports[m->export_count++];
                uint32_t nlen = read_leb128u(p+pos, &n); pos += n;
                memcpy(ex->name, p+pos, nlen < 63 ? nlen : 63); pos += nlen;
                ex->kind  = p[pos++];
                ex->index = read_leb128u(p+pos, &n); pos += n;
                printf("  export '%s' kind=%d idx=%u\n", ex->name, ex->kind, ex->index);
            }
            break;
        }
        case SEC_CODE: {
            uint32_t count = read_leb128u(p+pos, &n); pos += n;
            printf("[CODE] %u function bodies\n", count);
            /* func_count includes imports; code starts at import_func_count */
            int base = m->import_func_count;
            for (uint32_t i = 0; i < count && (base+(int)i) < MAX_FUNCS; i++) {
                uint32_t body_size = read_leb128u(p+pos, &n); pos += n;
                uint32_t body_start = pos;
                WasmFunc *fn = &m->funcs[base + i];
                fn->code_offset = body_start;
                fn->code_size   = body_size;
                /* Parse locals */
                uint32_t local_groups = read_leb128u(p+pos, &n); pos += n;
                int lcount = 0;
                for (uint32_t g = 0; g < local_groups; g++) {
                    uint32_t cnt  = read_leb128u(p+pos, &n); pos += n;
                    uint8_t  type = p[pos++];
                    for (uint32_t k = 0; k < cnt && lcount < MAX_LOCALS; k++)
                        fn->local_types[lcount++] = type;
                }
                fn->local_count = lcount;
                fn->local_start = pos;  /* instructions start here */
                pos = body_start + body_size;
            }
            break;
        }
        case SEC_DATA: {
            uint32_t count = read_leb128u(p+pos, &n); pos += n;
            printf("[DATA] %u data segments\n", count);
            for (uint32_t i = 0; i < count; i++) {
                uint32_t mem_idx = read_leb128u(p+pos, &n); pos += n; (void)mem_idx;
                /* Eval const expression to get offset */
                uint32_t offset = 0;
                if (p[pos] == OP_I32_CONST) {
                    pos++;
                    offset = (uint32_t)read_leb128s(p+pos, &n); pos += n;
                }
                if (p[pos] == OP_END) pos++;
                uint32_t dlen = read_leb128u(p+pos, &n); pos += n;
                if (m->memory && offset + dlen <= m->mem_pages * PAGE_SIZE)
                    memcpy(m->memory + offset, p+pos, dlen);
                printf("  data[%u] offset=%u len=%u\n", i, offset, dlen);
                pos += dlen;
            }
            break;
        }
        default:
            pos = sec_end;
            break;
        }
        pos = sec_end;
    }
    return 0;
}

/* ─── Load from file ─────────────────────────────────────────── */
static int load_file(WasmModule *m, const char *path) {
    FILE *f = fopen(path, "rb");
    if (!f) { perror(path); return -1; }
    fseek(f, 0, SEEK_END);
    m->size = (uint32_t)ftell(f);
    fseek(f, 0, SEEK_SET);
    m->bytes = malloc(m->size);
    must_read(m->bytes, 1, m->size, f);
    fclose(f);
    return 0;
}

/*
 * Built-in synthetic WASM module that prints "Hello, WASM World!\n"
 * Binary-encoded WAT:
 *   (module
 *     (import "wasi_snapshot_preview1" "fd_write"
 *       (func $fd_write (param i32 i32 i32 i32) (result i32)))
 *     (memory 1)
 *     (data (i32.const 0) "Hello, WASM World!\n")
 *     (func $main (export "_start")
 *       ;; iovec at byte 32: ptr=0, len=19
 *       (i32.store (i32.const 32) (i32.const 0))
 *       (i32.store (i32.const 36) (i32.const 19))
 *       ;; call fd_write(1, 32, 1, 40)
 *       (call $fd_write (i32.const 1)(i32.const 32)(i32.const 1)(i32.const 40))
 *       drop)
 *   )
 */
static uint8_t builtin_wasm[] = {
    0x00,0x61,0x73,0x6d, /* magic */
    0x01,0x00,0x00,0x00, /* version 1 */
    /* type section */
    0x01,0x0c,           /* section 1, size 12 (was 13: off-by-one desynced the parser) */
    0x02,                /* 2 types */
    0x60,0x04,0x7f,0x7f,0x7f,0x7f,0x01,0x7f,  /* (i32 i32 i32 i32)->i32 */
    0x60,0x00,0x00,      /* () -> () */
    /* import section */
    0x02,0x23,           /* section 2, size 35 (was 39; mod name is 22 chars, not 21) */
    0x01,                /* 1 import */
    0x16,                /* mod len 22 */
    'w','a','s','i','_','s','n','a','p','s','h','o','t','_','p','r','e','v','i','e','w','1',
    /* name */
    0x08,                /* name len 8 */
    'f','d','_','w','r','i','t','e',
    0x00,0x00,           /* kind=func, type 0 */
    /* function section */
    0x03,0x02,           /* section 3, size 2 */
    0x01,0x01,           /* 1 func, type 1 */
    /* memory section */
    0x05,0x03,           /* section 5, size 3 */
    0x01,0x00,0x01,      /* 1 memory, no max, 1 page */
    /* export section */
    0x07,0x0a,           /* section 7, size 10 */
    0x01,                /* 1 export */
    0x06,                /* name len 6 */
    '_','s','t','a','r','t',
    0x00,0x01,           /* kind=func, index 1 (func 0 is import) */
    /* code section */
    0x0a,0x1d,           /* section 10, size 29 (was 39) */
    0x01,                /* 1 body */
    0x1b,                /* body size 27 (was 37) */
    0x00,                /* 0 locals */
    /* i32.store(32, 0) — iovec ptr */
    0x41,0x20,           /* i32.const 32 */
    0x41,0x00,           /* i32.const 0  (ptr to string) */
    0x36,0x02,0x00,      /* i32.store align=2 offset=0 */
    /* i32.store(36, 19) — iovec len */
    0x41,0x24,           /* i32.const 36 */
    0x41,0x13,           /* i32.const 19 */
    0x36,0x02,0x00,      /* i32.store */
    /* call fd_write(1, 32, 1, 40) */
    0x41,0x01,           /* i32.const 1  (stdout) */
    0x41,0x20,           /* i32.const 32 (iovec ptr) */
    0x41,0x01,           /* i32.const 1  (iovec count) */
    0x41,0x28,           /* i32.const 40 (nwritten ptr) */
    0x10,0x00,           /* call 0 (fd_write) */
    0x1a,                /* drop */
    0x0b,                /* end */
    /* data section */
    0x0b,0x19,           /* section 11, size 25 (was 23) */
    0x01,                /* 1 segment */
    0x00,                /* mem 0 */
    0x41,0x00,0x0b,      /* i32.const 0, end */
    0x13,                /* data len 19 */
    'H','e','l','l','o',',',' ','W','A','S','M',' ','W','o','r','l','d','!','\n',
};

/* ─── Main ───────────────────────────────────────────────────── */
int main(int argc, char *argv[]) {
    printf("╔═══════════════════════════════════════╗\n");
    printf("║  WebAssembly Standalone Runtime       ║\n");
    printf("╚═══════════════════════════════════════╝\n\n");

    WasmModule m; memset(&m, 0, sizeof(m));

    if (argc > 1) {
        printf("Loading: %s\n\n", argv[1]);
        if (load_file(&m, argv[1]) < 0) return 1;
    } else {
        printf("No .wasm file given — using built-in 'Hello, WASM World!' module.\n\n");
        m.bytes = builtin_wasm;
        m.size  = sizeof(builtin_wasm);
    }

    /* Allocate linear memory */
    m.mem_pages = MEMORY_PAGES;
    m.memory = calloc(m.mem_pages * PAGE_SIZE, 1);

    /* Parse */
    if (parse_wasm(&m) < 0) return 1;
    if (m.mem_pages == 0) m.mem_pages = 1;

    printf("\n── Execution ────────────────────────────\n");

    /* Find and call _start export */
    int start_func = -1;
    for (int i = 0; i < m.export_count; i++) {
        if (m.exports[i].kind == 0 &&
            (strcmp(m.exports[i].name, "_start") == 0 ||
             strcmp(m.exports[i].name, "main")   == 0)) {
            start_func = (int)m.exports[i].index;
            printf("Found export '%s' → func[%d]\n\n", m.exports[i].name, start_func);
            break;
        }
    }

    if (start_func < 0) {
        printf("No _start/main export found.\n");
        printf("Available exports:\n");
        for (int i = 0; i < m.export_count; i++)
            printf("  [%d] '%s' kind=%d\n", i, m.exports[i].name, m.exports[i].kind);
        return 1;
    }

    execute_func(&m, (uint32_t)start_func);
    fflush(stdout);

    printf("\n── Done ─────────────────────────────────\n");
    free(m.memory);
    if (argc > 1) free(m.bytes);
    return 0;
}
