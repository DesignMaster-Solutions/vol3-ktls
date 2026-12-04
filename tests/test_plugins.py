"""Sessions/Keys rows against the guest's truth, and --pcap: the plaintext decrypted with the keys read from memory
is byte for byte what the guest sent."""
import hashlib
import os

from conftest import needs_ktls, needs_sample, sha256s, tagged, vol, write_pcaps

PAYLOAD_DIR = {("client", "tx"): "c2s", ("client", "rx"): "s2c", ("server", "rx"): "c2s", ("server", "tx"): "s2c"}


def socks():
    return {(int(s["pid"]), int(s["fd"])): s for s in tagged("sock")}


@needs_sample
@needs_ktls
def test_sessions_rows():
    rows = vol("linux.ktls.Sessions")
    assert len(rows) == len(socks())
    for r in rows:
        s = socks()[(r["PID"], r["FD"])]
        assert r["Inode"] == int(s["ino"])
        assert r["Local"] == s["local"] and r["Remote"] == s["remote"]
        assert r["Comm"] == f"ktls-{'cli' if s['role'] == 'client' else 'srv'}-{s['ns'][2:]}"
        assert r["State"] == "ESTABLISHED"
    sets = {(int(k["pid"]), int(k["fd"]), k["dir"]) for k in tagged("set")}
    for r in rows:
        assert (r["TxConf"] == "sw") == ((r["PID"], r["FD"], "tx") in sets)
        assert (r["RxConf"] == "sw") == ((r["PID"], r["FD"], "rx") in sets)
        assert r["TxConf"] in ("sw", "base") and r["RxConf"] in ("sw", "base")


@needs_sample
@needs_ktls
def test_sessions_netns_split():
    """Each namespace's sockets carry that namespace's inode (readlink /proc/self/ns/net in the guest)."""
    import re
    from conftest import truth_lines
    inum = {}
    for x in truth_lines():
        m = re.match(r"nsinode ns=(\w+) net:\[(\d+)\]", x)
        if m:
            inum[m.group(1)] = int(m.group(2))
    for r in vol("linux.ktls.Sessions"):
        assert r["NetNS"] == inum[socks()[(r["PID"], r["FD"])]["ns"]]


@needs_sample
@needs_ktls
def test_pid_filter():
    pid = int(tagged("ready")[0]["server"])
    rows = vol("linux.ktls.Keys", "--pid", str(pid))
    assert rows and {r["PID"] for r in rows} == {pid}


@needs_sample
@needs_ktls
def test_pcap_decrypts_to_what_was_sent(tmp_path):
    caps = write_pcaps(tmp_path)
    out = tmp_path / "out"
    out.mkdir()
    rows = vol("linux.ktls.Keys", "--pcap", *caps, out_dir=out)
    sums = sha256s()
    seen = set()
    for r in rows:
        s = socks()[(r["PID"], r["FD"])]
        name = f"{s['conn']}-{PAYLOAD_DIR[(s['role'], r['Dir'])]}"
        assert r["SHA256"] == sums[name], (name, r)
        assert r["Opened"] == r["Records"] > 0
        data = open(os.path.join(out, r["File"]), "rb").read()
        assert hashlib.sha256(data).hexdigest() == sums[name] and len(data) == r["Bytes"]
        seen.add(name)
    assert seen == set(sums)
    assert len(rows) == len(tagged("set"))


@needs_sample
@needs_ktls
def test_pcap_first_record_sequence():
    """FirstRecSeq is the rec_seq the guest installed (C2 starts at 5, as after a handshake)."""
    import tempfile
    d = tempfile.mkdtemp()
    rows = vol("linux.ktls.Keys", "--pcap", *write_pcaps(d), out_dir=d)
    want = {(int(k["pid"]), int(k["fd"]), k["dir"]): int(k["rec_seq"], 16) for k in tagged("set")}
    assert {(r["PID"], r["FD"], r["Dir"]): r["FirstRecSeq"] for r in rows} == want
    assert 5 in want.values()


@needs_sample
@needs_ktls
def test_pcap_unrelated_capture(tmp_path):
    """A capture without these connections gives one 'not in capture' row per direction, no exception."""
    from conftest import pcaps
    ns1 = pcaps()["ns1"]
    p = tmp_path / "ns1.pcap"
    p.write_bytes(ns1)
    rows = vol("linux.ktls.Keys", "--pcap", str(p), out_dir=tmp_path)
    ns2 = [r for r in rows if socks()[(r["PID"], r["FD"])]["ns"] == "ns2"]
    assert ns2 and all(r["File"] == "not in capture" and r["Records"] == 0 for r in ns2)
