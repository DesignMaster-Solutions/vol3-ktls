"""ktls_lib against the guest's own truth (serial log): no memory sample needed."""
import hashlib
import pytest

import ktls_lib as L
from conftest import needs_ktls, pcaps, sha256s, ss_truth, tagged

PAYLOAD_DIR = {("client", "tx"): "c2s", ("client", "rx"): "s2c", ("server", "rx"): "c2s", ("server", "tx"): "s2c"}


def socks():
    return {(int(s["pid"]), int(s["fd"])): s for s in tagged("sock")}


def sets():
    """{(pid, fd, dir): TRUTH set line} - the keys the guest installed."""
    return {(int(s["pid"]), int(s["fd"]), s["dir"]): s for s in tagged("set")}


@needs_ktls
def test_ss_line_equals_what_ss_printed():
    st, keys = ss_truth(), sets()
    nopad = {(int(n["pid"]), int(n["fd"])) for n in tagged("nopad") if n["rc"] == "0"}
    assert len(socks()) >= 6
    for (pid, fd), s in socks().items():
        tx, rx = keys.get((pid, fd, "tx")), keys.get((pid, fd, "rx"))
        any_ = tx or rx
        version = L.TLS_1_2 if any_["version"] == "1.2" else L.TLS_1_3
        cipher = next(c for c, v in L.CIPHERS.items() if v[0] == any_["cipher"])
        line = L.ss_line(version, cipher, 1 if tx else 0, 1 if rx else 0, False, (pid, fd) in nopad)
        assert line == st[int(s["ino"])], s


def test_ss_line_formats():
    assert L.ss_line(0, 0, 0, 0) == "tcp-ulp-tls rxconf: none txconf: none"
    assert L.ss_line(L.TLS_1_3, 54, 1, 1) == "tcp-ulp-tls version: 1.3 rxconf: sw txconf: sw"  # ss names no ChaCha
    assert L.ss_line(0x0302, 52, 2, 3, True, True) == \
        "tcp-ulp-tls version: unknown(770) cipher: aes-gcm-256 rxconf: hw-record txconf: hw zc_ro_tx no_pad_rx"
    assert L.ss_line(L.TLS_1_2, 51, 1, 7, True) == "tcp-ulp-tls version: 1.2 cipher: aes-gcm-128 rxconf: unknown(0) txconf: sw"


@needs_ktls
def test_capture_decrypts_with_the_keys_the_guest_set():
    """Every offloaded direction of every connection opens with the installed key and initial rec_seq, and the
    application data is exactly what the guest sent (sha256 of /run/payload/<conn>-<dir>)."""
    flows = {}
    for data in pcaps().values():
        flows.update(L.streams(data))
    sums, done = sha256s(), set()
    for (pid, fd, d), k in sets().items():
        s = socks()[(pid, fd)]
        la, lp = s["local"].rsplit(":", 1)
        ra, rp = s["remote"].rsplit(":", 1)
        flow = (la, int(lp), ra, int(rp)) if d == "tx" else (ra, int(rp), la, int(lp))
        cipher = next(c for c, v in L.CIPHERS.items() if v[0] == k["cipher"])
        version = L.TLS_1_2 if k["version"] == "1.2" else L.TLS_1_3
        salt = b"" if k["salt"] == "-" else bytes.fromhex(k["salt"])
        r = L.decrypt_stream(flows[flow], version, cipher, bytes.fromhex(k["key"]), salt, bytes.fromhex(k["iv"]),
                             [int(k["rec_seq"], 16)])
        name = f"{s['conn']}-{PAYLOAD_DIR[(s['role'], d)]}"
        assert r["first_seq"] == int(k["rec_seq"], 16)
        assert r["opened"] == r["records"] > 0
        assert set(r["types"]) == {23}
        assert hashlib.sha256(r["data"]).hexdigest() == sums[name], name
        done.add(name)
    assert done == set(sums)


@needs_ktls
def test_wrong_sequence_number_does_not_open():
    flows = {}
    for data in pcaps().values():
        flows.update(L.streams(data))
    for (pid, fd, d), k in sets().items():
        s = socks()[(pid, fd)]
        la, lp = s["local"].rsplit(":", 1)
        ra, rp = s["remote"].rsplit(":", 1)
        flow = (la, int(lp), ra, int(rp)) if d == "tx" else (ra, int(rp), la, int(lp))
        cipher = next(c for c, v in L.CIPHERS.items() if v[0] == k["cipher"])
        version = L.TLS_1_2 if k["version"] == "1.2" else L.TLS_1_3
        salt = b"" if k["salt"] == "-" else bytes.fromhex(k["salt"])
        seq = int(k["rec_seq"], 16)
        r = L.decrypt_stream(flows[flow], version, cipher, bytes.fromhex(k["key"]), salt, bytes.fromhex(k["iv"]),
                             [seq + 1, seq + 7])
        assert r["first_seq"] is None and r["opened"] == 0
        # the live rec_seq (after N records) finds the start on its own
        n = len(L.records(flows[flow]))
        r = L.decrypt_stream(flows[flow], version, cipher, bytes.fromhex(k["key"]), salt, bytes.fromhex(k["iv"]),
                             L.seq_candidates(seq + n, 2 ** 63, n))
        assert r["first_seq"] == seq


def test_seq_candidates():
    assert L.seq_candidates(10, 3, 2) == [3, 8, 9, 10]
    assert L.seq_candidates(0, 0, 0) == [0, 0]


def test_records_drop_incomplete_tail():
    rec = b"\x17\x03\x03\x00\x02ab"
    assert L.records(rec + rec[:4]) == [(rec[:5], b"ab")]
    assert L.records(rec * 2) == [(rec[:5], b"ab")] * 2
    assert L.records(b"") == []


def test_names():
    assert L.version_name(0x0303) == "1.2" and L.version_name(0x0304) == "1.3" and L.version_name(0) == "-"
    assert L.cipher_name(52) == "aes-gcm-256" and L.cipher_name(99) == "unknown(99)" and L.cipher_name(0) == "-"
    assert [L.user_config(c) for c in (0, 1, 2, 3, 4)] == [1, 2, 3, 4, 0]


# RFC 8448 section 3 (Simple 1-RTT Handshake): the application traffic keys and the two application_data records.
# In kernel terms the 12-byte iv is salt (4) || iv (8). The server sent its NewSessionTicket first with the same
# key, so its application_data record is sequence number 1; the client's is 0.
RFC8448_PAYLOAD = bytes(range(50))
RFC8448 = {
    "client": ("17422dda596ed5d9acd890e3c63f5051", "5b78923dee08579033e523d9", 0,
               "17030300 43a23f7054b62c94d0affafe8228ba55cbefacea42f914aa66bcab3f2b9819a8a5b46b395bd54a9a20441e2b62"
               "974e1f5a6292a2977014bd1e3deae63aeebb21694915e4"),
    "server": ("9f02283b6c9c07efc26bb9f2ac92e356", "cf782b88dd83549aadf1e984", 1,
               "17030300 432e937e11ef4ac740e538ad36005fc4a46932fc3225d05f82aa1b36e30efaf97d90e6dffc602dcb501a59a8fc"
               "c49c4bf2e5f0a21c0047c2abf332540dd032e167c2955d"),
}


def test_rfc8448_tls13_records():
    for side, (key, iv, seq, rec) in RFC8448.items():
        rec = bytes.fromhex(rec.replace(" ", ""))
        iv = bytes.fromhex(iv)
        r = L.decrypt_stream(rec, L.TLS_1_3, 51, bytes.fromhex(key), iv[:4], iv[4:], L.seq_candidates(seq + 1, 99, 1))
        assert (r["first_seq"], r["opened"], r["types"], r["data"]) == (seq, 1, [23], RFC8448_PAYLOAD), side
        assert L.open_record(L.TLS_1_3, 51, bytes.fromhex(key), iv[:4], iv[4:], seq + 1, rec[:5], rec[5:]) is None


# ---- synthetic captures: what the guest's clean loopback capture does not exercise ----------------------------
import struct  # noqa: E402


def _tcp(src, dst, sport, dport, seq, flags, payload, v6=False):
    tcp = struct.pack(">HHIIBBHHH", sport, dport, seq, 0, 5 << 4, flags, 65535, 0, 0) + payload
    if v6:
        ip = struct.pack(">IHBB", 6 << 28, len(tcp), 6, 64) + src + dst
        return b"\0" * 12 + b"\x86\xdd" + ip + tcp
    ip = struct.pack(">BBHHHBBH", 0x45, 0, 20 + len(tcp), 0, 0, 64, 6, 0) + src + dst
    return b"\0" * 12 + b"\x08\x00" + ip + tcp


def _pcap(frames):
    out = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    for f in frames:
        out += struct.pack("<IIII", 0, 0, len(f), len(f)) + f
    return out


def _pcapng(frames):
    shb = struct.pack("<IIIHHq", 0x0A0D0D0A, 28, 0x1A2B3C4D, 1, 0, -1) + struct.pack("<I", 28)
    idb = struct.pack("<IIHHI", 1, 20, 1, 0, 65535) + struct.pack("<I", 20)
    out = shb + idb
    for f in frames:
        pad = f + b"\0" * (-len(f) % 4)
        n = 32 + len(pad)
        out += struct.pack("<IIIIIII", 6, n, 0, 0, 0, len(f), len(f)) + pad + struct.pack("<I", n)
    return out


A, B = bytes([10, 0, 0, 1]), bytes([10, 0, 0, 2])


@pytest.mark.parametrize("capture", [_pcap, _pcapng])
@pytest.mark.parametrize("first,second,want", [
    (b"zebra", b"apple", b"zebra"),
    (b"apple", b"zebra", b"apple"),
    (b"zz", b"abcdef", b"zzcdef"),
    (b"zebra", b"ab", b"zebra"),
])
def test_equal_sequence_retransmission_keeps_capture_order(capture, first, second, want):
    """Conflicting copies must not be selected by lexicographic payload order."""
    frames = [_tcp(A, B, 1000, 443, 100, 0x02, b"")]
    frames += [_tcp(A, B, 1000, 443, 101, 0x18, p) for p in (first, second)]
    assert L.streams(capture(frames)) == {("10.0.0.1", 1000, "10.0.0.2", 443): want}


def test_conflicting_retransmission_preserves_rfc8448_authentication():
    """A later corrupt duplicate must not replace the captured RFC record."""
    key, iv, seq, record = RFC8448["client"]
    record = bytes.fromhex(record)
    corrupt = record[:5] + b"\x00" + record[6:]
    frames = [_tcp(A, B, 1000, 443, 100, 0x02, b"")]
    frames += [_tcp(A, B, 1000, 443, 101, 0x18, p) for p in (record, corrupt)]
    stream = L.streams(_pcap(frames))[("10.0.0.1", 1000, "10.0.0.2", 443)]
    iv = bytes.fromhex(iv)
    result = L.decrypt_stream(stream, L.TLS_1_3, 51, bytes.fromhex(key), iv[:4], iv[4:], [seq])
    assert (result["opened"], result["data"]) == (1, RFC8448_PAYLOAD)


def test_streams_reorder_retransmit_and_late_start():
    syn = _tcp(A, B, 1000, 443, 100, 0x02, b"")
    seg = [_tcp(A, B, 1000, 443, 101 + o, 0x18, d) for o, d in ((5, b"world"), (0, b"hello"), (0, b"hel"), (3, b"lowo"))]
    back = _tcp(B, A, 443, 1000, 7, 0x18, b"reply")  # no SYN seen: starts at the first segment
    flows = L.streams(_pcap([syn] + seg + [back]))
    assert flows[("10.0.0.1", 1000, "10.0.0.2", 443)] == b"helloworld"
    assert flows[("10.0.0.2", 443, "10.0.0.1", 1000)] == b"reply"
    # a hole ends the flow; data before the SYN-based start is not used as the start
    hole = L.streams(_pcap([syn, _tcp(A, B, 1000, 443, 101, 0x18, b"ab"), _tcp(A, B, 1000, 443, 110, 0x18, b"zz")]))
    assert hole[("10.0.0.1", 1000, "10.0.0.2", 443)] == b"ab"
    late = L.streams(_pcap([_tcp(A, B, 1000, 443, 103, 0x18, b"cd"), syn, _tcp(A, B, 1000, 443, 101, 0x18, b"ab")]))
    assert late[("10.0.0.1", 1000, "10.0.0.2", 443)] == b"abcd"


def test_streams_wraparound_pcapng_and_ipv6():
    syn = _tcp(A, B, 1, 2, 0xFFFFFFFE, 0x02, b"")
    data = [_tcp(A, B, 1, 2, 0xFFFFFFFF, 0x18, b"x"), _tcp(A, B, 1, 2, 0, 0x18, b"yz")]
    assert L.streams(_pcapng([syn] + data)) == {("10.0.0.1", 1, "10.0.0.2", 2): b"xyz"}
    a6, b6 = bytes(15) + b"\x01", bytes(15) + b"\x02"
    assert L.streams(_pcap([_tcp(a6, b6, 5, 6, 9, 0x18, b"v6", v6=True)])) == {("::1", 5, "::2", 6): b"v6"}
    try:
        L.streams(b"not a capture at all")
        assert False
    except ValueError:
        pass


def test_non_application_records_are_not_plaintext():
    """An alert record (type 21) inside the stream is opened and counted, but its body is not application data."""
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    key, iv = bytes(range(16)), bytes(range(12))
    recs = b""
    for seq, (typ, body) in enumerate(((23, b"data1"), (21, b"\x01\x00"), (23, b"data2"))):
        nonce = bytes(a ^ b for a, b in zip(iv, b"\0" * 4 + seq.to_bytes(8, "big")))
        inner = body + bytes([typ]) + b"\0\0"
        hdr = b"\x17\x03\x03" + (len(inner) + 16).to_bytes(2, "big")
        recs += hdr + AESGCM(key).encrypt(nonce, inner, hdr)
    r = L.decrypt_stream(recs, L.TLS_1_3, 51, key, iv[:4], iv[4:], [0])
    assert (r["opened"], r["types"], r["data"]) == (3, [23, 21, 23], b"data1data2")


def _pcap_link(linktype, frames, endian="<"):
    out = struct.pack(endian + "IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, linktype)
    for f in frames:
        out += struct.pack(endian + "IIII", 0, 0, len(f), len(f)) + f
    return out


def test_link_types():
    """Ethernet (+VLAN), Linux cooked v1/v2, raw IP, BSD loopback; big-endian pcap; unknown link types skipped."""
    eth = _tcp(A, B, 7, 8, 1, 0x18, b"payload")
    ip = eth[14:]
    v6 = _tcp(bytes(15) + b"\x01", bytes(15) + b"\x02", 7, 8, 1, 0x18, b"six", v6=True)[14:]
    want = {("10.0.0.1", 7, "10.0.0.2", 8): b"payload"}
    vlan = eth[:12] + b"\x81\x00\x00\x05\x88\xa8\x00\x06" + eth[12:]
    cases = {
        1: vlan,
        113: b"\0" * 14 + b"\x08\x00" + ip,
        276: b"\x08\x00" + b"\0" * 18 + ip,
        101: ip,
        0: struct.pack("<I", 2) + ip,
    }
    for lt, frame in cases.items():
        assert L.streams(_pcap_link(lt, [frame])) == want, lt
    assert L.streams(_pcap_link(1, [eth], ">")) == want
    assert L.streams(_pcap_link(0, [struct.pack("<I", 30) + v6])) == {("::1", 7, "::2", 8): b"six"}
    assert L.streams(_pcap_link(101, [v6])) == {("::1", 7, "::2", 8): b"six"}
    assert L.streams(_pcap_link(147, [ip])) == {}  # user link type: ignored
    # not TCP, truncated TCP header
    udp = ip[:9] + b"\x11" + ip[10:]
    assert L.streams(_pcap_link(101, [udp, ip[:30]])) == {}


def test_pcapng_variants():
    eth = _tcp(A, B, 7, 8, 1, 0x18, b"ng")
    want = {("10.0.0.1", 7, "10.0.0.2", 8): b"ng"}
    # big-endian section with a simple packet block
    shb = struct.pack(">IIIHHq", 0x0A0D0D0A, 28, 0x1A2B3C4D, 1, 0, -1) + struct.pack(">I", 28)
    idb = struct.pack(">IIHHI", 1, 20, 1, 0, 65535) + struct.pack(">I", 20)
    pad = eth + b"\0" * (-len(eth) % 4)
    spb = struct.pack(">III", 3, 16 + len(pad), len(eth)) + pad + struct.pack(">I", 16 + len(pad))
    assert L.streams(shb + idb + spb) == want
    # second interface with another link type, and an unknown block in between
    le = _pcapng([eth])
    idb2 = struct.pack("<IIHHI", 1, 20, 101, 0, 65535) + struct.pack("<I", 20)
    other = struct.pack("<II", 0x0BAD, 12) + struct.pack("<I", 12)
    ip = eth[14:]
    pad = ip + b"\0" * (-len(ip) % 4)
    n = 32 + len(pad)
    epb1 = struct.pack("<IIIIIII", 6, n, 1, 0, 0, len(ip), len(ip)) + pad + struct.pack("<I", n)
    flows = L.streams(le[:48] + idb2 + other + epb1)
    assert flows == want
    assert L.streams(le + struct.pack("<II", 1, 4)) == want  # broken trailing block length stops the walk


def _seal12(cipher, key, salt, iv, seq, payload, explicit):
    """A TLS 1.2 record built the RFC way, independently of ktls_lib (RFC 5288/6655 for AES, RFC 7905 for ChaCha)."""
    from cryptography.hazmat.primitives.ciphers import aead
    hdr3 = b"\x17\x03\x03"
    aad = seq.to_bytes(8, "big") + hdr3 + len(payload).to_bytes(2, "big")
    if explicit is None:  # ChaCha20: nonce = iv XOR seq, nothing explicit on the wire
        nonce = bytes(a ^ b for a, b in zip(iv, b"\0" * 4 + seq.to_bytes(8, "big")))
        body = aead.ChaCha20Poly1305(key).encrypt(nonce, payload, aad)
    else:
        nonce = salt + explicit
        box = aead.AESCCM(key, tag_length=16) if cipher == 53 else aead.AESGCM(key)
        body = explicit + box.encrypt(nonce, payload, aad)
    return hdr3 + len(body).to_bytes(2, "big") + body


def test_tls12_ccm_and_chacha_records():
    key16, key32, salt = bytes(range(16)), bytes(range(32)), b"\xaa\xbb\xcc\xdd"
    for cipher, key, iv, explicit in ((53, key16, bytes(8), True), (54, key32, bytes(range(12)), None),
                                      (52, key32, bytes(8), True)):
        stream = b"".join(_seal12(cipher, key, salt, iv, 7 + i, m, (7 + i).to_bytes(8, "big") if explicit else None)
                          for i, m in enumerate((b"first", b"second")))
        r = L.decrypt_stream(stream, L.TLS_1_2, cipher, key, b"" if cipher == 54 else salt, iv,
                             L.seq_candidates(9, 0, 2))
        assert (r["first_seq"], r["opened"], r["data"]) == (7, 2, b"firstsecond"), cipher


def test_unsupported_cipher_and_edge_records():
    try:
        L.decrypt_stream(b"\x17\x03\x03\x00\x20" + bytes(32), L.TLS_1_3, 55, bytes(16), bytes(4), bytes(8), [0])
        assert False
    except ValueError as e:
        assert "sm4-gcm" in str(e)
    assert L.decrypt_stream(b"", L.TLS_1_3, 55, b"", b"", b"", [0])["records"] == 0  # nothing to decrypt
    rec = b"\x17\x03\x03\x00\x02ab"
    assert L.records(rec + rec[:6]) == [(rec[:5], b"ab")]  # header complete, body short
    assert L.records(b"\x17\x03\x03\x00\x00") == [(b"\x17\x03\x03\x00\x00", b"")]
    # too short to hold a tag, and a TLS 1.3 record that is all padding: neither opens
    assert L.open_record(L.TLS_1_3, 51, bytes(16), bytes(4), bytes(8), 0, rec[:5], b"x" * 15) is None
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    hdr = b"\x17\x03\x03\x00\x13"
    pad = AESGCM(bytes(16)).encrypt(bytes(12), b"\0\0\0", hdr)
    assert L.open_record(L.TLS_1_3, 51, bytes(16), bytes(4), bytes(8), 0, hdr, pad) is None
    assert L.decrypt_stream(hdr + pad, L.TLS_1_3, 51, bytes(16), bytes(4), bytes(8), [-1, 1 << 64])["first_seq"] is None
    assert L.version_name(0x0302) == "unknown(770)"


def test_fin_is_not_a_syn():
    syn = _tcp(A, B, 1, 2, 50, 0x02, b"")
    fin = _tcp(A, B, 1, 2, 56, 0x11, b"!")  # FIN+ACK carrying the last byte
    assert L.streams(_pcap([syn, _tcp(A, B, 1, 2, 51, 0x18, b"hello"), fin]))[("10.0.0.1", 1, "10.0.0.2", 2)] == b"hello!"


def test_more_capture_variants():
    eth = _tcp(A, B, 7, 8, 1, 0x18, b"p")
    ip = eth[14:]
    v6 = _tcp(bytes(15) + b"\x01", bytes(15) + b"\x02", 7, 8, 1, 0x18, b"q", v6=True)[14:]
    want4, want6 = {("10.0.0.1", 7, "10.0.0.2", 8): b"p"}, {("::1", 7, "::2", 8): b"q"}
    for magic, e in ((0xA1B23C4D, "<"), (0xA1B23C4D, ">")):  # nanosecond pcap, both byte orders
        hdr = struct.pack(e + "IHHiIII", magic, 2, 4, 0, 0, 65535, 1)
        assert L.streams(hdr + struct.pack(e + "IIII", 0, 0, len(eth), len(eth)) + eth) == want4
    for lt in (12, 228, 229):
        assert L.streams(_pcap_link(lt, [ip])) == want4, lt
    for fam in (24, 28, 30):
        assert L.streams(_pcap_link(0, [struct.pack("<I", fam) + v6])) == want6, fam
    udp = ip[:9] + b"\x11" + ip[10:]
    udp6 = v6[:6] + b"\x11" + v6[7:]
    assert L.streams(_pcap_link(101, [udp, udp6, b"\x45" + b"\0" * 10, ip, v6])) == {**want4, **want6}


def test_authentication_failure_mid_stream_stops_there():
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    key, iv = bytes(range(16)), bytes(range(12))
    recs = []
    for seq, body in enumerate((b"one", b"two", b"three")):
        nonce = bytes(a ^ b for a, b in zip(iv, b"\0" * 4 + seq.to_bytes(8, "big")))
        hdr = b"\x17\x03\x03" + (len(body) + 17).to_bytes(2, "big")
        recs.append(hdr + AESGCM(key).encrypt(nonce, body + b"\x17", hdr))
    bad = recs[1][:-1] + bytes([recs[1][-1] ^ 1])
    r = L.decrypt_stream(recs[0] + bad + recs[2], L.TLS_1_3, 51, key, iv[:4], iv[4:], [0])
    assert (r["records"], r["opened"], r["data"], r["first_seq"]) == (3, 1, b"one", 0)
    r = L.decrypt_stream(recs[0], L.TLS_1_3, 51, key, iv[:4], iv[4:], [5])
    assert (r["first_seq"], r["opened"], r["data"], r["types"]) == (None, 0, b"", [])
    assert L.decrypt_stream(b"", L.TLS_1_3, 51, key, b"", b"", [0])["data"] == b""
