"""Kernel TLS formats and record decryption, without Volatility imports (the tests run this on fixtures).

- ss_line(): the `tcp-ulp-tls ...` text iproute2's `ss -tie` prints for a socket (misc/ss.c, tcp_tls_*), from the
  tls_context fields the kernel's tls_get_info() reports (net/tls/tls_main.c).
- streams(): TCP payload of every flow of a pcap/pcapng capture, reassembled per direction.
- decrypt_stream(): splits a flow into TLS records and opens them with keys read from memory (TLS 1.2 and 1.3;
  AES-GCM-128/256, AES-CCM-128, ChaCha20-Poly1305), finding the record sequence number of the first captured record.
"""
import struct

TLS_1_2, TLS_1_3 = 0x0303, 0x0304

# cipher_type -> (name, ISF struct, key, iv, salt) sizes as in include/uapi/linux/tls.h; rec_seq is always 8 bytes.
CIPHERS = {
    51: ("aes-gcm-128", "tls12_crypto_info_aes_gcm_128", 16, 8, 4),
    52: ("aes-gcm-256", "tls12_crypto_info_aes_gcm_256", 32, 8, 4),
    53: ("aes-ccm-128", "tls12_crypto_info_aes_ccm_128", 16, 8, 4),
    54: ("chacha20-poly1305", "tls12_crypto_info_chacha20_poly1305", 32, 12, 0),
    55: ("sm4-gcm", "tls12_crypto_info_sm4_gcm", 16, 8, 4),
    56: ("sm4-ccm", "tls12_crypto_info_sm4_ccm", 16, 8, 4),
    57: ("aria-gcm-128", "tls12_crypto_info_aria_gcm_128", 16, 8, 4),
    58: ("aria-gcm-256", "tls12_crypto_info_aria_gcm_256", 32, 8, 4),
}
REC_SEQ_SIZE = 8
TAG_SIZE = 16

# tls_context.tx_conf/rx_conf hold enum { TLS_BASE, TLS_SW, TLS_HW, TLS_HW_RECORD } (net/tls/tls.h);
# tls_user_config() maps them to TLS_CONF_BASE..TLS_CONF_HW_RECORD = 1..4 for userspace.
CONF = {0: "base", 1: "sw", 2: "hw", 3: "hw-record"}
TLS_HW = 2
SS_CONF = {1: "none", 2: "sw", 3: "hw", 4: "hw-record"}
SS_CIPHER = {51: "aes-gcm-128", 52: "aes-gcm-256"}  # ss names only these two; others print no cipher field


def version_name(v):
    return {TLS_1_2: "1.2", TLS_1_3: "1.3"}.get(v, "unknown(%d)" % v if v else "-")


def cipher_name(c):
    return CIPHERS[c][0] if c in CIPHERS else ("unknown(%d)" % c if c else "-")


def user_config(conf):
    """tls_user_config(): kernel enum -> TLS_CONF_* (0 for a value outside the enum)."""
    return conf + 1 if conf in CONF else 0


def ss_line(version, cipher, tx_conf, rx_conf, zerocopy_sendfile=False, rx_no_pad=False):
    """What `ss -tie` prints after the socket's tcp info for a kTLS socket, without the leading space."""
    out = ["tcp-ulp-tls"]
    if version:  # tls_get_info() only puts TLS_INFO_VERSION/CIPHER when non-zero
        out.append("version: " + {TLS_1_2: "1.2", TLS_1_3: "1.3"}.get(version, "unknown(%d)" % version))
    if cipher and cipher in SS_CIPHER:
        out.append("cipher: " + SS_CIPHER[cipher])
    for name, conf in (("rxconf", rx_conf), ("txconf", tx_conf)):
        u = user_config(conf)
        out.append("%s: %s" % (name, SS_CONF.get(u, "unknown(%d)" % u)))
    if tx_conf == TLS_HW and zerocopy_sendfile:
        out.append("zc_ro_tx")
    if rx_no_pad:
        out.append("no_pad_rx")
    return " ".join(out)


# ---- capture parsing -------------------------------------------------------------------------------------------

def _pcap_packets(data):
    magic = data[:4]
    if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
        e = "<"
    elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
        e = ">"
    else:
        raise ValueError("not a pcap or pcapng file")
    linktype = struct.unpack(e + "I", data[20:24])[0] & 0x0FFFFFFF
    off = 24
    while off + 16 <= len(data):
        incl = struct.unpack(e + "I", data[off + 8:off + 12])[0]
        yield linktype, data[off + 16:off + 16 + incl]
        off += 16 + incl


def _pcapng_packets(data):
    off, links, e = 0, [], "<"
    while off + 12 <= len(data):
        btype = struct.unpack(e + "I", data[off:off + 4])[0]
        if btype == 0x0A0D0D0A:  # section header: byte order magic decides the endianness
            e = "<" if data[off + 8:off + 12] == b"\x4d\x3c\x2b\x1a" else ">"
            links = []
        blen = struct.unpack(e + "I", data[off + 4:off + 8])[0]
        if blen < 12:
            break
        body = data[off + 8:off + blen - 4]
        if btype == 1:  # interface description
            links.append(struct.unpack(e + "H", body[:2])[0])
        elif btype == 6:  # enhanced packet
            ifid, _, _, cap = struct.unpack(e + "IIII", body[:16])
            yield links[ifid], body[20:20 + cap]
        elif btype == 3:  # simple packet (interface 0)
            yield links[0], body[4:]
        off += blen


def packets(data):
    """(linktype, frame) of every packet of a pcap or pcapng capture."""
    if data[:4] == b"\x0a\x0d\x0d\x0a":
        return _pcapng_packets(data)
    return _pcap_packets(data)


def _l3(linktype, frame):
    """(ethertype, network-layer bytes) for the link types tcpdump writes on Linux."""
    if linktype == 1:  # Ethernet (also Linux loopback)
        et, off = struct.unpack(">H", frame[12:14])[0], 14
        while et in (0x8100, 0x88A8):  # VLAN tags
            et, off = struct.unpack(">H", frame[off + 2:off + 4])[0], off + 4
        return et, frame[off:]
    if linktype == 113:  # Linux cooked (SLL)
        return struct.unpack(">H", frame[14:16])[0], frame[16:]
    if linktype == 276:  # SLL2 (tcpdump -i any)
        return struct.unpack(">H", frame[0:2])[0], frame[20:]
    if linktype in (12, 101, 228, 229):  # raw IP
        return (0x86DD if frame[0] >> 4 == 6 else 0x0800), frame
    if linktype == 0:  # BSD loopback
        fam = struct.unpack("<I", frame[:4])[0]
        return (0x86DD if fam in (24, 28, 30) else 0x0800), frame[4:]
    return None, b""


def _ip_str(b):
    if len(b) == 4:
        return ".".join(str(x) for x in b)
    import ipaddress
    return str(ipaddress.IPv6Address(b))


def tcp_segments(data):
    """((src, sport, dst, dport), seq, flags, payload) of every TCP segment in the capture."""
    for linktype, frame in packets(data):
        et, ip = _l3(linktype, frame)
        if et == 0x0800 and len(ip) >= 20 and ip[9] == 6:
            ihl, total = (ip[0] & 15) * 4, struct.unpack(">H", ip[2:4])[0]
            src, dst, tcp = ip[12:16], ip[16:20], ip[ihl:total]
        elif et == 0x86DD and len(ip) >= 40 and ip[6] == 6:  # no extension headers
            plen = struct.unpack(">H", ip[4:6])[0]
            src, dst, tcp = ip[8:24], ip[24:40], ip[40:40 + plen]
        else:
            continue
        if len(tcp) < 20:
            continue
        sport, dport, seq = struct.unpack(">HHI", tcp[:8])
        doff = (tcp[12] >> 4) * 4
        yield (_ip_str(src), sport, _ip_str(dst), dport), seq, tcp[13], tcp[doff:]


def streams(data):
    """{(src, sport, dst, dport): bytes} with the payload of each direction in sequence order. Equal-sequence
    retransmissions keep capture order; other overlaps prefer the lower sequence offset. A hole ends the flow
    there (shortcut: no gap marking,
    the bytes after a hole would not split into records anyway)."""
    segs, isn = {}, {}
    for flow, seq, flags, payload in tcp_segments(data):
        if flags & 0x02:  # SYN: data starts at seq + 1
            isn[flow] = (seq + 1) & 0xFFFFFFFF
        if payload:
            segs.setdefault(flow, []).append((seq, payload))
    out = {}
    for flow, lst in segs.items():
        base = isn.get(flow, lst[0][0])
        # Sort only by sequence offset: tuple ordering would choose the payload
        # lexicographically when retransmissions have the same sequence number.
        rel = sorted(((((s - base) & 0xFFFFFFFF), p) for s, p in lst), key=lambda segment: segment[0])
        buf = bytearray()
        for r, p in rel:
            if r > len(buf):
                break
            buf += p[len(buf) - r:]
        out[flow] = bytes(buf)
    return out


# ---- TLS records -----------------------------------------------------------------------------------------------

def records(stream):
    """Complete TLS records of a flow as (header, body); bytes after the last complete record are dropped."""
    out, off = [], 0
    while off + 5 <= len(stream):
        n = struct.unpack(">H", stream[off + 3:off + 5])[0]
        if off + 5 + n > len(stream):
            break
        out.append((stream[off:off + 5], stream[off + 5:off + 5 + n]))
        off += 5 + n
    return out


def _aead(cipher, key):
    from cryptography.hazmat.primitives.ciphers import aead
    if cipher in (51, 52):
        return aead.AESGCM(key)
    if cipher == 53:
        return aead.AESCCM(key, tag_length=TAG_SIZE)
    if cipher == 54:
        return aead.ChaCha20Poly1305(key)
    raise ValueError("decryption of %s records is not implemented" % cipher_name(cipher))


def _xor_seq(iv12, seq):
    pad = b"\0" * (len(iv12) - 8) + struct.pack(">Q", seq)
    return bytes(a ^ b for a, b in zip(iv12, pad))


def open_record(version, cipher, key, salt, iv, seq, header, body):
    """(content type, plaintext) of one record, or None if it does not authenticate with this sequence number.
    TLS 1.2 AES: nonce = salt || explicit nonce (first 8 bytes of the record), AAD = seq || type || version || len.
    TLS 1.2 ChaCha20 and every TLS 1.3 cipher: nonce = (salt || iv) XOR seq. TLS 1.3: AAD = the record header and
    the plaintext ends with the real content type plus zero padding (RFC 8446 5.2)."""
    from cryptography.exceptions import InvalidTag
    aead = _aead(cipher, key)
    explicit = version == TLS_1_2 and cipher != 54
    if explicit:
        nonce, ct = salt + body[:8], body[8:]
    else:
        nonce, ct = _xor_seq(salt + iv, seq), body
    if len(ct) < TAG_SIZE:
        return None
    if version == TLS_1_3:
        aad = header
    else:
        aad = struct.pack(">Q", seq) + header[:3] + struct.pack(">H", len(ct) - TAG_SIZE)
    try:
        pt = aead.decrypt(nonce, ct, aad)
    except InvalidTag:
        return None
    if version != TLS_1_3:
        return header[0], pt
    inner = pt.rstrip(b"\0")
    if not inner:
        return None
    return inner[-1], inner[:-1]


def decrypt_stream(stream, version, cipher, key, salt, iv, seq_candidates):
    """Opens every record of one flow direction. The record sequence number is not on the wire, so the first record
    is tried with each candidate (the memory gives the live rec_seq: records already sent or read come before it)
    and the one that authenticates is kept; the rest follow in order. Returns
    {first_seq, records, opened, data (application_data plaintext), types} with first_seq None if none matched."""
    recs = records(stream)
    res = {"first_seq": None, "records": len(recs), "opened": 0, "data": b"", "types": []}
    if not recs:
        return res
    _aead(cipher, key)  # unsupported cipher: ValueError before trying anything
    first = None
    for s in dict.fromkeys(x for x in seq_candidates if 0 <= x < 1 << 64):
        if open_record(version, cipher, key, salt, iv, s, *recs[0]):
            first = s
            break
    if first is None:
        return res
    res["first_seq"] = first
    data = bytearray()
    for i, (h, b) in enumerate(recs):
        r = open_record(version, cipher, key, salt, iv, first + i, h, b)
        if r is None:
            break
        res["opened"] += 1
        res["types"].append(r[0])
        if r[0] == 23:
            data += r[1]
    res["data"] = bytes(data)
    return res


def seq_candidates(live_seq, info_seq, n_records):
    """First-record sequence numbers worth trying: the setsockopt value kept in crypto_info (unless a getsockopt
    overwrote it with the live one), then live - k for every k up to the records seen on the wire."""
    return [info_seq] + [live_seq - k for k in range(n_records, -1, -1)]
