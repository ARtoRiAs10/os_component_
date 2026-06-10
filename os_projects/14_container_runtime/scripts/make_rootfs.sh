#!/bin/bash
set -e
ROOTFS="${1:-/tmp/myroot}"
echo "Creating minimal rootfs at: $ROOTFS"
mkdir -p "$ROOTFS"/{bin,sbin,lib,lib64,usr/bin,proc,sys,dev,tmp,etc,root}
chmod 1777 "$ROOTFS/tmp"
for BIN in sh bash ls cat echo cp mv rm mkdir ps id uname hostname; do
    BIN_PATH=$(which "$BIN" 2>/dev/null) || continue
    cp "$BIN_PATH" "$ROOTFS/bin/" 2>/dev/null || true
done
copy_libs() {
    local bin="$1"; [ -f "$bin" ] || return
    ldd "$bin" 2>/dev/null | grep -oP '(/[^ ]+\.so[^ ]*)' | while read -r lib; do
        [ -f "$lib" ] || continue
        dir="$ROOTFS$(dirname $lib)"; mkdir -p "$dir"
        cp -n "$lib" "$dir/" 2>/dev/null || true
    done
}
for BIN in "$ROOTFS"/bin/*; do copy_libs "$BIN"; done
cp /lib64/ld-linux-x86-64.so.2 "$ROOTFS/lib64/" 2>/dev/null || true
echo "root:x:0:0:root:/root:/bin/sh" > "$ROOTFS/etc/passwd"
echo "root:x:0:"                     > "$ROOTFS/etc/group"
echo "127.0.0.1 localhost container" > "$ROOTFS/etc/hosts"
echo "container"                     > "$ROOTFS/etc/hostname"
echo "Rootfs ready at: $ROOTFS"
ls "$ROOTFS"
echo "Run: sudo ./container run $ROOTFS /bin/sh"
