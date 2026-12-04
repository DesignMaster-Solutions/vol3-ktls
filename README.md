# vol3-ktls: kernel TLS sessions and keys from Linux memory (Volatility 3)

Status: in construction for the 2026 Volatility Plugin Contest. Nothing below is claimed until a test on a real
memory sample shows it; this README is updated with each commit.

What works today, tested on the Debian 6.1.0-54 sample (`sample/`, 16 tests): `linux.ktls.Sessions` prints the
same `tcp-ulp-tls ...` text `ss -tiepnH` printed for each of the 6 kTLS sockets of the guest, `linux.ktls.Keys`
returns what `getsockopt(SOL_TLS, TLS_TX/TLS_RX)` returned for each of the 10 directions (TLS 1.2 AES-GCM-128,
TLS 1.3 AES-GCM-256, TLS 1.3 ChaCha20-Poly1305), and `linux.ktls.Keys --pcap` decrypts the guest's loopback
captures with those keys to plaintext whose sha256 equals what the guest sent, including a message the receiver
never read. The decryptor also opens the TLS 1.3 records of RFC 8448. Kernels 6.12 and 5.10: next.

## Scope

Linux kernel TLS (kTLS, `CONFIG_TLS`, the `tls` module) moves TLS record encryption into the kernel. Once a socket
is switched to kTLS (`setsockopt(SOL_TLS, TLS_TX/TLS_RX)`, done by OpenSSL with `ktls`, nginx `ssl_conf_command
Options KTLS`, HAProxy and others), the record keys, IVs, salts and record sequence numbers live in the socket's
`tls_context` inside the kernel, not only in the process. No Volatility 3 plugin reads them today.

Planned plugins:

- `linux.ktls.Sessions`: every kTLS socket with owning process, 4-tuple, TLS version, cipher, TX/RX mode
  (sw / hw / hw-record) and record sequence, printed in the format of `ss -tie` (`tcp-ulp-tls` line).
- `linux.ktls.Keys`: the TX/RX key material per socket (key, salt, IV, rec_seq), with an export the decryptor below
  reads.
- `--pcap` mode: decrypt the TLS application-data records of a capture of the same connection with the keys taken
  from memory, the memory-to-network bridge the 2025 winner (XFRM Inspector) was praised for.

Validation is against ground truth printed by a benign guest before the dump (`ss -tie`, the keys it set, the
sha256 of the plaintext it sent). Kernels: Debian 5.10, 6.1, 6.12 as in the sibling repos.

## License

Volatility Software License 1.0 (LICENSE.txt), the license the contest asks for.
