"""The plugins' output equals what the live kernel reported before the dump: `ss -tiepnH` for Sessions and
getsockopt(SOL_TLS, TLS_TX/TLS_RX) for Keys, socket by socket."""
from conftest import needs_ktls, needs_sample, ss_truth, tagged, vol


@needs_sample
@needs_ktls
def test_sessions_ss_line_equals_ss():
    rows = vol("linux.ktls.Sessions")
    st = ss_truth()
    got = {r["Inode"]: r["SsLine"] for r in rows}
    assert got == st
    assert len(rows) == len(tagged("sock"))


@needs_sample
@needs_ktls
def test_keys_equal_getsockopt():
    want = {(int(g["pid"]), int(g["fd"]), g["dir"]): (g["key"], g["salt"], g["iv"], g["rec_seq"], g["version"],
                                                       g["cipher"]) for g in tagged("getsockopt")}
    rows = vol("linux.ktls.Keys")
    got = {(r["PID"], r["FD"], r["Dir"]): (r["Key"], r["Salt"], r["IV"], r["RecSeq"], r["Version"], r["Cipher"])
           for r in rows}
    assert {k: v for k, v in got.items() if k in want} == want
    assert len(want) >= 6 and len(got) == len(tagged("set"))


@needs_sample
@needs_ktls
def test_keys_live_state_where_getsockopt_was_not_called():
    """The C1 and C3 servers never called getsockopt, so its crypto_info still holds the setsockopt IV/rec_seq. Keys must
    report the live ones from cipher_context: rec_seq = installed + records the kernel processed (all records it
    sent; the records the reader consumed), and for TLS 1.2 the explicit IV advanced by the same count."""
    import ktls_lib as L
    from conftest import pcaps
    flows = {}
    for data in pcaps().values():
        flows.update(L.streams(data))
    asked = {(int(g["pid"]), int(g["fd"]), g["dir"]) for g in tagged("getsockopt")}
    socks = {(int(s["pid"]), int(s["fd"])): s for s in tagged("sock")}
    read = {(int(e["pid"]), int(e["fd"])): int(e["read"]) for e in tagged("exchange")}
    rows = {(r["PID"], r["FD"], r["Dir"]): r for r in vol("linux.ktls.Keys")}
    checked = 0
    for k in tagged("set"):
        key = (int(k["pid"]), int(k["fd"]), k["dir"])
        if key in asked:
            continue
        s = socks[key[:2]]
        la, lp = s["local"].rsplit(":", 1)
        ra, rp = s["remote"].rsplit(":", 1)
        flow = (la, int(lp), ra, int(rp)) if k["dir"] == "tx" else (ra, int(rp), la, int(lp))
        version = L.TLS_1_2 if k["version"] == "1.2" else L.TLS_1_3
        cipher = next(c for c, v in L.CIPHERS.items() if v[0] == k["cipher"])
        salt = b"" if k["salt"] == "-" else bytes.fromhex(k["salt"])
        seq0 = int(k["rec_seq"], 16)
        recs = L.records(flows[flow])
        if k["dir"] == "tx":
            n = len(recs)
        else:  # records whose plaintext the reader consumed
            n = total = 0
            for i, (h, b) in enumerate(recs):
                total += len(L.open_record(version, cipher, bytes.fromhex(k["key"]), salt, bytes.fromhex(k["iv"]),
                                           seq0 + i, h, b)[1])
                if total > read[key[:2]]:
                    break
                n += 1
        iv = bytes.fromhex(k["iv"])
        if version == L.TLS_1_2 and cipher != 54:
            iv = (int.from_bytes(iv, "big") + n).to_bytes(len(iv), "big")
        r = rows[key]
        assert (r["Key"], r["RecSeq"], r["IV"]) == (k["key"], f"{seq0 + n:016x}", iv.hex()), key
        assert n > 0
        checked += 1
    assert checked == 3
