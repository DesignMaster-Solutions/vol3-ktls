# Memory samples

Three dumps of the same benign guest: Debian 12 `6.1.0-54-cloud-amd64` (6.1.190-1), Debian 13
`6.12.115+deb13.1-cloud-amd64` (6.12.115-2) and Debian 11 `5.10.0-32-amd64` (5.10.223-1). For 5.10 the sample uses
the generic kernel, not the cloud one: Debian's 5.10 cloud kernel is built without kernel TLS
(`# CONFIG_TLS is not set` in its `/boot/config-*`). The dumps, their ISFs and the captures are assets of release
v1.0.0 (`fetch.sh` downloads them and checks every sha256); the uncompressed sha256 are in
`expected/ktls-<kernel>.elf.sha256` and the ground truth the tests compare against is
`expected/serial-<kernel>.log` (the `TRUTH` lines; the captures are in it too, as base64).

## What the guest runs

`guest/init` is PID 1 of an Alpine 3.20 userland (plus `kmod`, `iproute2-ss`, `tcpdump`, `util-linux-misc`). It
loads `tls.ko`, the AEAD modules the kernel TLS code asks the crypto API for (`gcm`, `ccm`, `chacha20poly1305`...)
and `inet_diag`/`tcp_diag` (for `ss`), all taken from the Debian kernel package by the builder. Then, for each of two
network namespaces (`unshare -n`), `guest/ns-run` brings `lo` up, starts `tcpdump -i lo`, and runs
`guest/ktls_demo.c`, which forks a client (`ktls-cli-<n>`) and a server (`ktls-srv-<n>`) that open loopback TCP
connections, attach the `tls` ULP and install fixed test keys with `setsockopt(SOL_TLS, TLS_TX/TLS_RX)`, the way a
TLS library does after its handshake. No handshake and no real keys: the keys are a pattern generated in the guest,
and nothing leaves the loopback interface.

| Conn | Namespace | TLS | Directions offloaded | Traffic |
|---|---|---|---|---|
| C1 | ns1 | 1.2, AES-GCM-128 | client TX only, server RX only (`txconf: none` on the server) | 2 records client to server, read by the server (the kernel decrypts them) |
| C2 | ns1 | 1.3, AES-GCM-256, rec_seq starting at 5 | both ways on both ends; server RX with `TLS_RX_EXPECT_NO_PAD` (6.0+) | a short message and a 20000-byte one (2 records) to the server, a reply back |
| C3 | ns2 | 1.3, ChaCha20-Poly1305 (5.10 has no ChaCha in kTLS: the setsockopt is refused and both ends fall back to TLS 1.2 AES-GCM-256) | both ways on both ends | 3 messages to the server, which reads only 2 (the third stays queued, still encrypted), a reply back |

Each process prints what it installed (`TRUTH set`, key/salt/iv/rec_seq), each socket's inode and addresses
(`TRUTH sock`), and after the traffic what `getsockopt(SOL_TLS, ...)` returns (`TRUTH getsockopt`: the live IV and
record sequence). The C1 and C3 servers skip that getsockopt on purpose: getsockopt copies the live IV and rec_seq
over the values kept in `tls_context.crypto_send/crypto_recv`, so only on those sockets does the kernel still hold the
setsockopt values next to the live ones (C1 is TLS 1.2, whose explicit IV advances with each record), which is what
makes a plugin that reads the wrong copy fail a test. Then `ns-run`
stops the capture and prints `ss -tiepnH` (the kernel's own `tcp-ulp-tls ...` line per socket), the namespace inode
and the capture as base64 with its sha256. Finally `init` prints `ps`, the sha256 of every payload
(`/run/payload/<conn>-<c2s|s2c>`) and `GUEST_READY_FOR_DUMP`.

## Rebuilding

Requirements: Docker with linux/amd64 emulation. QEMU runs in TCG mode (no KVM); `-cpu max,la57=off` because the
kernel is built with `X86_5LEVEL=y` and Volatility needs 4-level paging in the dump. A few minutes per kernel once
the kernel packages are downloaded.

```
./build_sample.sh        # 6.1, writes work/: ktls-<KVER>.elf, serial-<KVER>.log, isf/linux/<KVER>.json.xz
WORK=$PWD/work-6.12 SUITE=trixie KVER=6.12.115+deb13.1-cloud-amd64 ./build_sample.sh
WORK=$PWD/work-5.10 SUITE=bullseye TOOLS_SUITE=bookworm KVER=5.10.0-32-amd64 ./build_sample.sh
```

The builder downloads the Debian kernel image (for `vmlinuz` and the modules) and its `-dbg` package (for
`vmlinux`) and runs dwarf2json once per work dir; files already there are reused. The ISF of `vmlinux` alone is
enough: the kTLS types (`tls_context`, `tls_prot_info`, `cipher_context`, `tls12_crypto_info_*`) are declared in
`include/net/tls.h`, which built-in networking code also includes, so they are in the vmlinux DWARF even though
`tls` is a module. The builder checks that and stops if a kernel's ISF lacks them. PIDs, ports, inodes, namespace
inodes and the dump hash change on every rebuild; the tests read them from the serial log.
