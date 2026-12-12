# vol3-ktls: write-up

## Why

TLS used to be entirely a userspace matter: the library (OpenSSL, BoringSSL, GnuTLS...) held the keys in the
process and encrypted every record before `write()`. Since Linux 4.13 the kernel can do the record layer itself
(kernel TLS, `CONFIG_TLS`; Documentation/networking/tls.rst, https://docs.kernel.org/networking/tls.html): after the
handshake the library calls `setsockopt(fd, SOL_TCP, TCP_ULP, "tls")` and `setsockopt(fd, SOL_TLS, TLS_TX/TLS_RX,
&crypto_info)` with the record key, salt, IV and sequence number, and from then on plain `send()`/`recv()` and
`sendfile()` carry TLS records encrypted and decrypted in the kernel, or by the NIC when it supports TLS offload.
The point is speed (zero-copy `sendfile()` of static files over TLS):

- OpenSSL 3.0 and later use kTLS when built with `enable-ktls` and the `KTLS` option is set (OpenSSL documentation,
  `SSL_CTX_set_options(3)`, `SSL_OP_ENABLE_KTLS`).
- nginx 1.21.4 and later turn it on with `ssl_conf_command Options KTLS` (F5/NGINX blog, "Improving NGINX
  Performance with Kernel TLS and SSL_sendfile()",
  https://www.f5.com/company/blog/nginx/improving-nginx-performance-with-kernel-tls).
- HAProxy's development tree has kTLS support being hardened in late 2026 (commits such as "BUG/MEDIUM: ssl: disable
  kTLS on OpenSSL versions affected by a known bug", 2026-11-04, and "BUG/MEDIUM: rawsock: don't take a short kTLS
  read for the end of data", 2026-11-24, github.com/haproxy/haproxy).

For an examiner this moves the keys. With userspace TLS the record keys are somewhere in the process heap, in a
library-specific structure; with kTLS they sit in a fixed kernel structure, `struct tls_context`, attached to the
socket. A memory image taken while the connection is open therefore holds, at a known place, exactly what is needed
to decrypt the connection's traffic. Volatility 3 has no plugin for it (the develop tree was checked on 2026-12-04:
nothing about `tls_context` or kTLS under `linux/`; no third-party plugin found on GitHub either).

The 2025 contest winner, XFRM Inspector, read IPsec SAs from memory and decrypted a capture in Wireshark ("bridge the
gap between memory and network forensics"). kTLS is the same gesture for TLS, with one difference: Wireshark decrypts
TLS from handshake secrets (`SSLKEYLOGFILE`), which the kernel never receives. So the plugin brings its own
decryptor, driven by what the kernel holds.

## What the plugins show

- `linux.ktls.Sessions`: one row per kTLS socket, with the fields `ss -tie` prints for it (version, cipher, `rxconf`,
  `txconf`, `no_pad_rx`, `zc_ro_tx`) both as columns and as the exact `tcp-ulp-tls ...` text.
- `linux.ktls.Keys`: one row per offloaded direction with key, salt, IV and record sequence number, as
  `getsockopt(SOL_TLS, TLS_TX/TLS_RX)` returns them on the live system. `-r json` is the export.
- `linux.ktls.Keys --pcap`: the application data of each direction, decrypted from a capture.

Examples with real output: [usage.md](usage.md).

## Design

- **Finding the sockets.** Volatility's `linux.sockstat` already walks task -> fd -> `socket_file_ops` -> `socket` ->
  `sock` and decodes addresses and state; the plugin keeps the TCP sockets (IPv4 and IPv6), reads
  `inet_connection_sock.icsk_ulp_ops` and keeps those whose `tcp_ulp_ops.name` is `"tls"`. Comparing the name instead
  of the address of `tls_ulp_ops` matters: that symbol lives in `tls.ko`, so it is not in the vmlinux symbol table.
  `icsk_ulp_data` is the `tls_context`. The socket inode (`socket_alloc.vfs_inode`) is what `ss -e` shows as `ino:`.
- **Types without the module.** The tls module's structures are declared in `include/net/tls.h`, and built-in code
  (TCP, the socket layer, device offload helpers) includes that header, so the vmlinux DWARF carries `tls_context`,
  `tls_prot_info`, `cipher_context` and the `tls12_crypto_info_*` structs even when `tls` is a module. Checked on
  the three Debian kernels; the sample builder fails if a kernel's ISF lacks them. No module ISF is needed.
- **Layout differences are read from the ISF, not hard-coded.** `cipher_context` holds `char *iv, *rec_seq` up to
  6.1 and inline arrays in 6.12; the plugin checks whether the member is a pointer. `rx_no_pad` and
  `zerocopy_sendfile` exist from 6.0; on older kernels the flags are false. The per-cipher struct (key, iv, salt,
  rec_seq sizes) is chosen by `crypto_info.cipher_type`; if this kernel's ISF has no struct for that cipher (5.10 has
  no ChaCha20), the row says so instead of guessing an offset.
- **Which copy of the IV and sequence number.** The kernel keeps two: the `crypto_info` given to `setsockopt`
  (inside `crypto_send`/`crypto_recv`) and the live `cipher_context` (`tx`/`rx`), which advances with every record
  (and, in TLS 1.2, so does the explicit IV). `getsockopt` returns the key from the first and the IV and sequence
  number from the second, and it does so by copying the live values *into* the kernel's `crypto_info` before copying
  that out (`do_tls_getsockopt_conf()`). So `crypto_info` holds the setsockopt values until someone calls getsockopt,
  and the live ones after. `Keys` reports what getsockopt would return: key and salt from `crypto_info`, IV and
  rec_seq from `cipher_context`. The sample has sockets of both kinds (the guest skips getsockopt on two), so a plugin
  reading the wrong copy fails a test on the sockets that skipped it.
- **`ss` text.** `tls_get_info()` (net/tls/tls_main.c) puts version and cipher only when non-zero, maps
  `tx_conf`/`rx_conf` through `tls_user_config()` (`TLS_BASE..TLS_HW_RECORD` -> `TLS_CONF_BASE..TLS_CONF_HW_RECORD`,
  1..4), adds `ZC_RO_TX` only for `tx_conf == TLS_HW`, and `RX_NO_PAD` when set. iproute2's `ss` (misc/ss.c)
  prints `rxconf` before `txconf` and names only the two AES-GCM ciphers. `ktls_lib.ss_line()` does the same, so a
  ChaCha20 socket prints no `cipher:` field, as `ss` does.
- **Decrypting a capture.** `ktls_lib` reads pcap and pcapng (Ethernet, Linux cooked v1/v2, raw IP, BSD loopback),
  reassembles each TCP direction from the SYN (equal-sequence retransmissions preserve capture order;
  differing-offset overlaps prefer the lower offset), and splits it
  into TLS records. Nonces and additional data follow RFC 5288/7905 (TLS 1.2: salt || explicit nonce for AES,
  IV XOR sequence for ChaCha20; AAD = sequence || type || version || length) and RFC 8446 (TLS 1.3: IV XOR sequence,
  AAD = record header, content type and padding at the end of the plaintext). The sequence number of a record is not
  on the wire: memory gives the live one, the capture gives the number of records, and the first record is tried
  with `live - k` for every k up to that number (plus the setsockopt value); AEAD authentication picks the one that
  is right, so a wrong guess cannot produce plaintext. AES-GCM, AES-CCM and ChaCha20-Poly1305 use the `cryptography`
  package; SM4 and ARIA keys are shown but not decrypted.

## Validation

The guest (see [sample/README.md](../sample/README.md)) prints, before the dump, the kernel's own view of every
socket: `ss -tiepnH` (the `tcp-ulp-tls` line), what `getsockopt(SOL_TLS)` returns, the keys installed, the
loopback capture and the sha256 of every message sent.

Results with Volatility 3 2.28.2:

| Kernel | Tests | What they compare |
|---|---|---|
| 6.1.0-54-cloud-amd64 | 38 passed | 6 `ss` lines, 7 getsockopt directions, 3 live-state directions, 10 decrypted directions (sha256), RFC 8448, synthetic captures |
| 6.12.115+deb13.1-cloud-amd64 | 38 passed | the same, on the 6.12 layout (IV and rec_seq arrays inside `cipher_context`) |
| 5.10.0-32-cloud-amd64 | 26 passed, 12 skipped by design | no kTLS in Debian 11: both plugins give no rows and the "no `tls` in tcp_ulp_list" message; the lib tests that need no sample still run |

The table is the 12 December rerun, including nine new regression cases for equal-sequence retransmissions.
Seven of those failed before the correction; all nine pass afterwards. A controlled capture containing a
published RFC 8448 record and a corrupt duplicate changes from 0 authenticated records to 1, recovering its
50-byte payload exactly. This is a synthetic reproduction, not a field incident. The unchanged guest captures
and memory samples still exercise the public plugins. A new mutation campaign limited to `streams()` detects
40/40 generated mutants with no survivors or timeouts; it does not rerun the entire historical campaign below.
[Commands and complete outputs](evidence/retransmissions-20261212/README.md).

**Tests that catch defects.** `tests/sabotage.py` plants 21 defects in the plugin and the library, one at a time,
and runs the memory tests. On 6.1 and on 6.12: 17 of 17 non-equivalent defects caught. The 4 equivalent ones
change no output of any plugin mode on these samples: the ULP name check (the guest has no TCP socket with another
ULP), and three capture-parsing defects (start of the TCP stream, retransmitted bytes, non-application records)
that the guest's clean loopback capture never exercises; each of those three makes a synthetic-capture test in
`tests/test_lib.py` fail (checked by applying them to a copy). Every caught defect failed on an assertion, not on a
crash. `tests/run_mutmut.sh` (mutmut 3 on `ktls_lib.py`, running `test_lib.py` only): 627 mutants killed, 2
timeouts, 38 survived. The survivors were reviewed one by one; they are equivalent on any valid input: signed
versus unsigned unpacking of lengths that never reach 2^15 (TLS records) or 2^31 (pcap), `AESCCM(tag_length=16)`
versus its default of 16, the wording of error messages, slice ends one byte past data that the IP length already
bounds, and `break` versus `return` at the end of a generator. The first mutation run had 157 survivors; the
synthetic tests (link types, pcapng, reordering, TLS 1.2 CCM and ChaCha20 records built independently from the
RFCs, authentication failure mid-stream) were written against that list, and each killed mutant is a test seen red.

## Limits

- **Tested**: Debian 6.1.190 and 6.12.115 (x86-64), TLS 1.2 AES-GCM-128, TLS 1.3 AES-GCM-256 and ChaCha20-Poly1305,
  software mode (`sw`) in both directions, `no_pad_rx`. Debian 11's kernels (5.10) are built without kTLS
  (`# CONFIG_TLS is not set`, cloud and generic flavours), so the 5.10 sample shows the "no kTLS" message only; the
  5.x layout (pointers in `cipher_context`, no `rx_no_pad`) is the 6.1 one, which is tested.
- **Not tested**: NIC offload (`hw`, `hw-record`, `zc_ro_tx`): no such NIC under QEMU. In `hw` mode the key is still
  in `crypto_info`, so `Keys` should read it, but this is not verified. AES-CCM-128 decryption is implemented and
  covered by the same code path as GCM, not by a sample. SM4/ARIA: keys only.
- **Keys only for open connections**: when a socket is closed its `tls_context` is freed (and the kernel zeroes the
  crypto info). TLS 1.3 KeyUpdate replaces the key; only the current one is in memory, so records before the update
  do not decrypt.
- **Captures**: TCP over IPv4/IPv6 without extension headers; a hole in the capture ends that direction there.
  Equal-sequence retransmissions keep capture order. For overlaps with different starting sequences, the lower
  offset wins; this is not a universal first-seen policy or a model of every operating system's TCP stack.
  The first captured record must be a record boundary reached from the start of the TCP stream (the SYN must be in
  the capture, or the capture must start on a record).
- **Userspace TLS is out of scope**: a program doing TLS in the library (OpenSSL's default) has no `tls_context`.
- **Ground truth from the same guest**: the expected values come from the guest itself (`ss`, getsockopt, its own
  sha256), not from a second implementation; the decryptor is checked independently against RFC 8448.
