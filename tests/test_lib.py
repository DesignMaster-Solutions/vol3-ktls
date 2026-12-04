"""ktls_lib against the guest's own truth (serial log): no memory sample needed."""
import hashlib

import ktls_lib as L
from conftest import pcaps, sha256s, ss_truth, tagged

PAYLOAD_DIR = {("client", "tx"): "c2s", ("client", "rx"): "s2c", ("server", "rx"): "c2s", ("server", "tx"): "s2c"}


def socks():
    return {(int(s["pid"]), int(s["fd"])): s for s in tagged("sock")}


def sets():
    """{(pid, fd, dir): TRUTH set line} - the keys the guest installed."""
    return {(int(s["pid"]), int(s["fd"]), s["dir"]): s for s in tagged("set")}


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
