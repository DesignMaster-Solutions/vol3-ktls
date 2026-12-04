#!/bin/bash
# Runs inside the builder container with the work directory mounted at /work.
set -euo pipefail
cd /work
KVER="${KVER:-6.1.0-54-cloud-amd64}"
MEM="${MEM:-512}"
OUT="ktls-$KVER.elf"

apt_kernel_list() {
  . /etc/os-release
  if [ -n "${SUITE:-}" ] && [ "$SUITE" != "$VERSION_CODENAME" ]; then  # kernel from another suite than the tools
    echo "deb [arch=amd64] http://deb.debian.org/debian $SUITE main" > /etc/apt/sources.list.d/kernel.list
  fi
  apt-get update -qq
}
unpack() {  # dpkg-deb -x reports a false EOF on the 5.10 -dbg data.tar.xz; plain tar reads it
  dpkg-deb -x "$1" "$2" || ar p "$1" data.tar.xz | tar -xJ -C "$2"
}

# The guest loads tls.ko (and inet_diag/tcp_diag for ss): the image package carries the modules, kept in modules/.
if [ ! -d "modules/lib/modules/$KVER" ]; then
  apt_kernel_list
  mkdir -p debs && (cd debs && apt-get download "linux-image-$KVER:amd64")
  rm -rf kimg && mkdir kimg && unpack debs/linux-image-${KVER}_*.deb kimg
  [ -f "vmlinuz-$KVER" ] || cp "kimg/boot/vmlinuz-$KVER" .
  mkdir -p modules && mv kimg/lib modules/ 2>/dev/null || mv kimg/usr/lib modules/
  rm -rf kimg
fi

if [ ! -f "vmlinux-$KVER" ]; then
  [ -f /etc/apt/sources.list.d/kernel.list ] || apt_kernel_list
  mkdir -p debs && (cd debs && apt-get download "linux-image-$KVER-dbg:amd64")
  rm -rf kpkg && mkdir kpkg && unpack debs/linux-image-$KVER-dbg_*.deb kpkg
  # bullseye ships a one-line stub in /boot and the real System.map in the -dbg package
  cp "$(ls "kpkg/usr/lib/debug/boot/System.map-$KVER" 2>/dev/null || echo "kimg/boot/System.map-$KVER")" .
  cp "kpkg/usr/lib/debug/boot/vmlinux-$KVER" .
  dpkg-deb -f debs/linux-image-$KVER-dbg_*.deb Version > kernel.version
  rm -rf kpkg
fi

echo "[inner] building initramfs from rootfs.tar"
rm -rf /tmp/rootfs && mkdir /tmp/rootfs && tar -xf rootfs.tar -C /tmp/rootfs
# Only the modules the guest needs and what they depend on (modules.dep of the full tree), then depmod.
M="modules/lib/modules/$KVER"
# tls + the AEADs it asks the crypto API for (request_module needs them in the image) + inet_diag/tcp_diag for ss
GUEST_MODULES="tls gcm ghash_generic ctr ccm chacha20poly1305 chacha_generic poly1305_generic inet_diag tcp_diag"
depmod -b modules "$KVER"
python3 - "$M" $GUEST_MODULES > /tmp/mods <<'PYM'
import os, re, sys
root, want = sys.argv[1], sys.argv[2:]
dep = {}
for line in open(os.path.join(root, "modules.dep")):
    k, _, v = line.partition(":")
    dep[k] = v.split()
name = lambda p: re.sub(r"\.ko(\.\w+)?$", "", os.path.basename(p)).replace("-", "_")
out, todo = set(), [k for k in dep if name(k) in want]
builtin = {name(x.strip()) for x in open(os.path.join(root, "modules.builtin"))}
missing = set(want) - {name(k) for k in todo} - builtin
# a kernel without CONFIG_TLS (Debian 11) still gets a sample: the guest reports it and the plugins must say so
print(f"[inner] not in this kernel: {sorted(missing)}" if missing else "[inner] all guest modules found", file=sys.stderr)
while todo:
    k = todo.pop()
    if k not in out:
        out.add(k); todo += dep[k]
print("\n".join(sorted(out)))
PYM
cat /tmp/mods
mkdir -p "/tmp/rootfs/lib/modules/$KVER"
cp "$M"/modules.order "$M"/modules.builtin* "/tmp/rootfs/lib/modules/$KVER/" 2>/dev/null || true
(cd "$M" && cpio -pdm --quiet "/tmp/rootfs/lib/modules/$KVER" < /tmp/mods)
depmod -b /tmp/rootfs "$KVER"
(cd /tmp/rootfs && find . -print0 | cpio --null -o -H newc --quiet) | gzip -1 > initramfs.gz
rm -rf /tmp/rootfs

echo "[inner] booting guest (TCG, ${MEM} MB)"
rm -f serial.log qmp.sock "$OUT"
qemu-system-x86_64 -machine q35 -accel tcg -cpu max,la57=off -smp 1 -m "$MEM" \
  -kernel "vmlinuz-$KVER" -initrd initramfs.gz \
  -append "console=ttyS0 rdinit=/init quiet" \
  -display none -serial file:serial.log -monitor none \
  -qmp unix:qmp.sock,server=on,wait=off -no-reboot &
QPID=$!

for i in $(seq 1 900); do
  grep -q GUEST_READY_FOR_DUMP serial.log 2>/dev/null && break
  kill -0 "$QPID" 2>/dev/null || { echo "qemu died"; cat serial.log; exit 1; }
  if grep -q GUEST_FAILED serial.log 2>/dev/null; then cat serial.log; kill "$QPID"; exit 1; fi
  sleep 2
done
grep -q GUEST_READY_FOR_DUMP serial.log || { echo "timeout waiting for guest"; cat serial.log; exit 1; }
cat serial.log

echo "[inner] dump-guest-memory"
OUT="$OUT" python3 - <<'PY'
import json, socket, time
s = socket.socket(socket.AF_UNIX); s.connect("/work/qmp.sock"); f = s.makefile("rw")
def cmd(c, **a):
    f.write(json.dumps({"execute": c, "arguments": a} if a else {"execute": c}) + "\n"); f.flush()
    while True:
        r = json.loads(f.readline())
        if "return" in r or "error" in r:
            return r
f.readline(); print(cmd("qmp_capabilities"))
print(cmd("stop"))
print(cmd("dump-guest-memory", paging=False, protocol="file:/work/" + __import__("os").environ["OUT"]))
print(cmd("quit"))
PY
wait "$QPID" || true
ls -la "$OUT"

if [ ! -f "isf/linux/$KVER.json.xz" ]; then
  echo "[inner] dwarf2json ($(cat /usr/local/share/dwarf2json.rev))"
  mkdir -p isf/linux
  dwarf2json linux --elf "vmlinux-$KVER" --system-map "System.map-$KVER" | xz -T0 -6 > "isf/linux/$KVER.json.xz"
fi
# The plugins read tls_context and the tls12_crypto_info_* structs. They come from tls.ko's header, but built-in
# code includes <net/tls.h> too, so the vmlinux DWARF already carries them; stop here if a kernel ever does not.
xz -dc "isf/linux/$KVER.json.xz" | python3 -c '
import json, sys
u = json.load(sys.stdin)["user_types"]
need = ["tls_context", "tls_prot_info", "cipher_context", "tls_crypto_info", "tls12_crypto_info_aes_gcm_128",
        "tls12_crypto_info_aes_gcm_256", "tcp_ulp_ops", "inet_connection_sock"]
miss = [t for t in need if t not in u]
print("[inner] ISF kernel TLS types:", "missing " + str(miss) if miss else "all present",
      "| chacha20:", "tls12_crypto_info_chacha20_poly1305" in u)
sys.exit(1 if miss else 0)'

ls -la isf/linux
cp serial.log "serial-$KVER.log"
sha256sum "$OUT" | tee "$OUT.sha256"
echo "[inner] done"
