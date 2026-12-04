"""The plugins' output equals what the live kernel reported before the dump: `ss -tiepnH` for Sessions and
getsockopt(SOL_TLS, TLS_TX/TLS_RX) for Keys, socket by socket."""
from conftest import needs_sample, ss_truth, tagged, vol


@needs_sample
def test_sessions_ss_line_equals_ss():
    rows = vol("linux.ktls.Sessions")
    st = ss_truth()
    got = {r["Inode"]: r["SsLine"] for r in rows}
    assert got == st
    assert len(rows) == len(tagged("sock"))


@needs_sample
def test_keys_equal_getsockopt():
    want = {(int(g["pid"]), int(g["fd"]), g["dir"]): (g["key"], g["salt"], g["iv"], g["rec_seq"], g["version"],
                                                       g["cipher"]) for g in tagged("getsockopt")}
    rows = vol("linux.ktls.Keys")
    got = {(r["PID"], r["FD"], r["Dir"]): (r["Key"], r["Salt"], r["IV"], r["RecSeq"], r["Version"], r["Cipher"])
           for r in rows}
    assert got == want
    assert len(want) >= 7
