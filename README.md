# vol3-ktls: kernel TLS sessions and keys from Linux memory (Volatility 3)

An incident responder has a server memory image and encrypted traffic, but no TLS handshake secrets.
This plugin uses the kernel's record keys to recover the captured application data.

Two Volatility 3 plugins for Linux kernel TLS (kTLS). When a program hands its TLS connection to the kernel
(`setsockopt(SOL_TLS, TLS_TX/TLS_RX)`, what OpenSSL 3 built with `enable-ktls`, nginx with
`ssl_conf_command Options KTLS`, HAProxy and others do after the handshake), the kernel encrypts and decrypts the
TLS records itself, and the record keys live in the socket's `tls_context` in kernel memory. The plugins find every
such socket, print what `ss -tie` prints for it, recover the key, salt, IV and record sequence number of each
direction, and **decrypt a packet capture of the same connections** with those keys, bridging memory forensics and
network forensics the way the 2025 winner (XFRM Inspector) did for IPsec.

Entry to the 2026 Volatility Plugin Contest, separate from our vol3-io-uring, vol3-cbpf, vol3-keyring,
vol3-fsnotify and vol3-ipc entries.

**12 December correction:** equal-sequence retransmissions now keep capture order instead of choosing bytes
lexicographically. In a controlled capture containing an RFC 8448 record followed by a corrupt duplicate,
the old code opened 0 records; the fixed code opens 1 and recovers the exact 50-byte RFC payload.
[Reproduction, test output, scope and limits](docs/evidence/retransmissions-20261212/README.md).

| Plugin | What it shows |
|---|---|
| `linux.ktls.Sessions` | Every TCP socket with the `tls` ULP: network namespace, process, fd, socket inode, local and remote address, TCP state, TLS version, cipher, TX and RX mode (`base` = not offloaded, `sw`, `hw`, `hw-record`), and `SsLine`, the exact `tcp-ulp-tls version: 1.3 cipher: aes-gcm-256 rxconf: sw txconf: sw` text `ss -tie` prints for the socket (including `no_pad_rx` and `zc_ro_tx`). |
| `linux.ktls.Keys` | One row per offloaded direction (TX, RX): version, cipher, key, salt, IV and record sequence number in hex, the values `getsockopt(SOL_TLS, TLS_TX/TLS_RX)` would return on the live system. |
| `linux.ktls.Keys --pcap <file> [<file>...]` | Matches each direction to its TCP flow in pcap/pcapng captures, reassembles the stream, opens every TLS record with the key from memory (finding the sequence number of the first captured record by authentication) and writes the application data of each direction to a file: records seen and opened, first record sequence number, bytes, sha256. |

`--pid` keeps the sockets of some processes. Both plugins take `-r json`, which is the key export (one JSON object
per direction). `--pcap` writes into Volatility's output directory (`-o`).

## Forensic applications

| What the plugins recover | Why it matters |
|---|---|
| Plaintext of kTLS connections from a capture plus a memory image | Traffic captured at the network edge is unreadable TLS; with an image of the server or client taken while the connection was open, `--pcap` turns it into the requests and responses, without the private key and without the process' own memory (the key is in the kernel). |
| Data the receiver never read | Records queued in a socket after the last `recv()` are in the capture and decrypt with the RX key; the sample shows one. |
| Which processes hold kTLS sockets, in which network namespace | Containers have their own namespaces; the rows carry the namespace inode as in `/proc/<pid>/ns/net`. |
| Mode per direction (`sw`, `hw`, `hw-record`) | Shows where the crypto runs; `hw` and `hw-record` mean a NIC with TLS offload is in the path. |
| Live record sequence numbers | How many records each direction has processed; with the capture, which records were already consumed by the reader. |
| The exact `ss -tie` text | Same format as the live tool, so analysts' habits and parsers apply to memory. |

Why not Wireshark directly: Wireshark decrypts TLS from an `SSLKEYLOGFILE` (handshake secrets). The kernel never
sees those; it only holds the derived record key and IV. `--pcap` decrypts from exactly what the kernel holds.

## Install and run

Requires Volatility 3 (tested with 2.28.2), the Python package `cryptography` (only for `--pcap`) and the kernel's
ISF. Use the plugin directory with `-p`:

```
git clone https://github.com/DesignMaster-Solutions/vol3-ktls
vol -p vol3-ktls/plugins -s <isf dir> -f memory.elf linux.ktls.Sessions
vol -p vol3-ktls/plugins -s <isf dir> -f memory.elf -r json linux.ktls.Keys > keys.json
vol -p vol3-ktls/plugins -s <isf dir> -f memory.elf -o out linux.ktls.Keys --pcap capture.pcap
```

Or copy `plugins/linux/ktls.py` and `ktls_lib.py` into `volatility3/framework/plugins/linux/`. Real output on the
samples is in [docs/usage.md](docs/usage.md); how it works and what it does not do is in
[docs/writeup.md](docs/writeup.md).

## Building the ISF

`dwarf2json linux --elf vmlinux --system-map System.map` on the kernel's debug `vmlinux` is enough, even though `tls`
is a module: the kTLS structures are declared in `include/net/tls.h`, which built-in networking code includes too,
so `tls_context`, `tls_prot_info`, `cipher_context` and `tls12_crypto_info_*` are in the vmlinux DWARF. Checked on
Debian 5.10, 6.1 and 6.12 (`sample/builder/inner.sh` stops if a kernel's ISF lacks them). If yours does not have
them, add the module's types: `dwarf2json linux --elf vmlinux --elf-types tls.ko ...` with `tls.ko` from the
kernel's debug package.

## Output formats

- `Sessions`: `NetNS PID Comm FD Inode Local Remote State Version Cipher TxConf RxConf SsLine`.
- `Keys`: `NetNS PID Comm FD Inode Local Remote Dir Version Cipher Key Salt IV RecSeq Note`. `Salt` is `-` for
  ChaCha20-Poly1305 (its 12-byte IV has no salt part). `RecSeq` is the 64-bit sequence number of the next record.
  `Note` says why a direction has no key (cipher whose struct this kernel's ISF lacks).
- `Keys --pcap`: `NetNS PID Comm FD Inode Local Remote Dir Flow Capture Records Opened FirstRecSeq Bytes SHA256 File`;
  `Flow` is `src:port>dst:port` of the direction, `File` the plaintext written (or the reason there is none:
  `not in capture`, `no record authenticates with this key`).
- `Version` is `1.2` or `1.3`; `Cipher` one of `aes-gcm-128`, `aes-gcm-256`, `aes-ccm-128`, `chacha20-poly1305`,
  `sm4-gcm`, `sm4-ccm`, `aria-gcm-128`, `aria-gcm-256`. `--pcap` decrypts the first four.

## Kernel structures used

`task_struct -> files -> file (socket_file_ops) -> socket_alloc { socket, vfs_inode }` (via Volatility's
`linux.sockstat`), `socket.sk -> inet_connection_sock.icsk_ulp_ops -> tcp_ulp_ops.name == "tls"`,
`icsk_ulp_data -> tls_context`:

| Field | Used for |
|---|---|
| `prot_info.version`, `prot_info.cipher_type` | Version and cipher of `Sessions` and of `ss` (what `tls_get_info()` reports) |
| `tx_conf`, `rx_conf` (3-bit fields) | Mode per direction, mapped as `tls_user_config()` does for `ss` |
| `rx_no_pad`, `zerocopy_sendfile` (6.0+) | The `no_pad_rx` and `zc_ro_tx` flags of `ss` |
| `crypto_send`, `crypto_recv` (`union tls_crypto_context`) | `info.version`, `info.cipher_type`, and through the cipher's `tls12_crypto_info_*` struct the key and salt |
| `tx`, `rx` (`cipher_context`) | Live IV (after the salt) and record sequence number; `char *` pointers up to 6.1, arrays inside the struct in 6.12 |
| `tcp_ulp_list` | Whether the `tls` ULP is registered at all (to say so when a kernel has no kTLS) |

## Validation

`sample/` builds a benign guest (Alpine userland in QEMU, Debian kernels 6.1.190 and 6.12.115, plus 5.10.223 as the
"no kTLS" case) with three kTLS connections in two network namespaces, captured with `tcpdump` on loopback (see
[sample/README.md](sample/README.md)). Before the dump the guest prints `ss -tiepnH`, the keys it installed, what
`getsockopt(SOL_TLS)` returns after the traffic, the capture (base64) and the sha256 of every message it sent. The
tests compare the plugins with that truth:

- `tests/test_native.py`: `SsLine` equals the `tcp-ulp-tls` text of `ss` for every socket (6 per kernel); `Keys`
  equals `getsockopt` for every direction that called it, and on the socket that did not (whose `crypto_info` still
  holds the setsockopt values) the live IV and rec_seq equal the installed ones plus the records the kernel
  processed.
- `tests/test_plugins.py`: `--pcap` plaintext of every direction (10 per kernel) has the sha256 of what the guest
  sent, including a message the receiver never read; `FirstRecSeq` equals the installed sequence number (5 on one
  connection, as after a handshake); namespaces, inodes, addresses, comm, `--pid`, a capture missing a connection.
- `tests/test_lib.py`: the same truth without the memory sample, plus the TLS 1.3 application_data records of
  RFC 8448 (independent of our guest), a wrong sequence number failing authentication, and the `ss` formats.
- `tests/test_unsupported.py`: on the 5.10 sample both plugins return no rows and one clear message.
- `tests/sabotage.py` breaks the plugins one defect at a time (wrong direction's key, IV without skipping the salt,
  rec_seq from the wrong copy, conf off by one, nonce without the sequence XOR...) and checks a test fails;
  `tests/run_mutmut.sh` runs mutation testing on `ktls_lib.py`. Results are in [docs/writeup.md](docs/writeup.md).

## Troubleshooting

- *No rows and "no "tls" in tcp_ulp_list"*: the image has no kTLS (module not loaded, or `CONFIG_TLS` not set; Debian
  11 kernels are built without it). No kTLS socket can exist.
- *No rows, no message*: kTLS is available but no socket uses it at dump time (connections closed, or the program
  does TLS in userspace, which is the default of OpenSSL without `enable-ktls`).
- *`--pcap` says `not in capture`*: the capture has no packet of that 4-tuple (other interface, other time, NAT).
- *`--pcap` says `no record authenticates with this key`*: the capture does not start at a record boundary we can
  find, or the connection was rekeyed (TLS 1.3 KeyUpdate installs a new key; memory has only the current one).
- *Unsatisfied symbol table requirement*: the ISF does not match the kernel (see "Building the ISF").

## License

Volatility Software License 1.0 (LICENSE.txt), the license the contest asks for.
