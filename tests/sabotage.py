"""Breaks the plugins on purpose, one defect at a time, and checks that the memory tests notice each one.
A sabotage that leaves every test green is a hole in the tests, unless every plugin prints exactly what it printed
before on this sample (an "equivalent" sabotage: the broken branch is not taken on this kernel).
Needs the memory sample (see sample/README.md). Usage: .venv/bin/python tests/sabotage.py [name filter]
Run it per kernel with KVER/KTLS_WORK as for pytest."""
import os
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
P = "linux/ktls.py"
LIB = "linux/ktls_lib.py"
SABOTAGES = [
    ("ULP name not checked", P, '.name) != "tls":', '.name) == "":'),
    ("RX key read from crypto_send", P, "(ctx.crypto_send if tx else ctx.crypto_recv).info",
     "ctx.crypto_send.info"),
    ("RX IV/rec_seq read from the TX cipher_context", P, "cctx = ctx.tx if tx else ctx.rx", "cctx = ctx.tx"),
    ("IV read without skipping the salt", P, "self.read(iv_addr + slen, ivlen)", "self.read(iv_addr, ivlen)"),
    ("rec_seq taken from crypto_info", P, 'd["seq"] = int.from_bytes(self.read(seq_addr',
     'd["seq"] = d["info_seq"] + 0 * int.from_bytes(self.read(seq_addr'),
    ("IV taken from crypto_info", P, 'd["iv"] = self.read(iv_addr + slen, ivlen)', 'd["iv"] = d["info_iv"]'),
    ("tx_conf and rx_conf swapped", P, '"tx_conf": int(ctx.tx_conf), "rx_conf": int(ctx.rx_conf)',
     '"tx_conf": int(ctx.rx_conf), "rx_conf": int(ctx.tx_conf)'),
    ("rx_no_pad never read", P, '"nopad": bool(self.has_nopad and int(ctx.rx_no_pad))', '"nopad": False'),
    ("inode of the socket struct, not socket_alloc.vfs_inode", P,
     'relative_child_offset("vfs_inode") - \\', 'relative_child_offset("vfs_inode") * 0 - \\'),
    ("pid option ignored", P, 'create_pid_filter(self.config.get("pid"))', "create_pid_filter(None)"),
    ("flow of an RX key taken in the TX direction", P,
     'flow = (local + remote) if k["dir"] == "tx" else (remote + local)', "flow = local + remote"),
    ("only the setsockopt rec_seq tried for the first record", P,
     'L.seq_candidates(k["seq"], k["info_seq"], len(L.records(data)))', '[k["info_seq"]]'),
    ("ss prints txconf before rxconf", LIB, '(("rxconf", rx_conf), ("txconf", tx_conf))',
     '(("txconf", tx_conf), ("rxconf", rx_conf))'),
    ("ss names ChaCha20", LIB, 'SS_CIPHER = {51: "aes-gcm-128", 52: "aes-gcm-256"}',
     'SS_CIPHER = {51: "aes-gcm-128", 52: "aes-gcm-256", 54: "chacha20-poly1305"}'),
    ("conf printed without tls_user_config's +1", LIB, "return conf + 1 if conf in CONF else 0",
     "return conf if conf in CONF else 0"),
    ("TLS 1.3 nonce without the sequence XOR", LIB, "nonce, ct = _xor_seq(salt + iv, seq), body",
     "nonce, ct = salt + iv, body"),
    ("TLS 1.3 padding/content type not stripped", LIB, "return inner[-1], inner[:-1]", "return 23, pt"),
    ("TLS 1.2 AAD length includes the tag", LIB, 'struct.pack(">H", len(ct) - TAG_SIZE)',
     'struct.pack(">H", len(ct))'),
    ("TCP data assumed to start at the first captured segment", LIB, "base = isn.get(flow, lst[0][0])",
     "base = lst[0][0]"),
    ("retransmitted bytes appended twice", LIB, "buf += p[len(buf) - r:]", "buf += p"),
    ("non-application records kept in the plaintext", LIB, "if r[0] == 23:", "if True:"),
]


def outputs(plugins):
    """Text output of every plugin mode on the sample, the way the tests run them."""
    sys.path.insert(0, os.path.join(ROOT, "tests"))
    from conftest import ELF, WORK, write_pcaps
    d = tempfile.mkdtemp()
    caps = write_pcaps(d)
    runs = [["linux.ktls.Sessions"], ["linux.ktls.Keys"], ["linux.ktls.Keys", "--pcap", *caps],
            ["linux.ktls.Keys", "--pcap", caps[0]]]
    out = [subprocess.run([os.path.join(ROOT, ".venv", "bin", "vol"), "-q", "-r", "json", "-o", d, "-p", plugins,
                           "-s", os.path.join(WORK, "isf"), "-f", ELF, *p], capture_output=True, text=True).stdout
           for p in runs]
    shutil.rmtree(d)
    return out


if __name__ == "__main__":
    holes = equivalent = 0
    only = sys.argv[1] if len(sys.argv) > 1 else ""
    for name, f, old, new in SABOTAGES:
        if only not in name:
            continue
        d = tempfile.mkdtemp()
        shutil.copytree(os.path.join(ROOT, "plugins"), os.path.join(d, "plugins"))
        path = os.path.join(d, "plugins", f)
        src = open(path).read()
        assert src.count(old) == 1, f"anchor not unique/found: {name}"
        open(path, "w").write(src.replace(old, new))
        r = subprocess.run([sys.executable, "-m", "pytest", "-q", "-x", "-p", "no:cacheprovider",
                            os.path.join(ROOT, "tests", "test_native.py"), os.path.join(ROOT, "tests", "test_plugins.py")],
                           env={**os.environ, "KTLS_PLUGINS": os.path.join(d, "plugins")},
                           capture_output=True, text=True)
        caught = r.returncode != 0
        same = not caught and outputs(os.path.join(d, "plugins")) == outputs(os.path.join(ROOT, "plugins"))
        equivalent += same
        holes += not caught and not same
        last = [x for x in r.stdout.splitlines() if x.startswith("FAILED")][:1]
        verdict = "CAUGHT" if caught else "SAME  " if same else "MISSED"
        print(f"{verdict}  {name}  {last[0][7:100] if last else ''}", flush=True)
        shutil.rmtree(d)
    ran = sum(only in s[0] for s in SABOTAGES)
    print(f"{ran - holes - equivalent}/{ran - equivalent} sabotages caught"
          + (f", {equivalent} equivalent on this sample (same output of every plugin mode)" if equivalent else ""))
    sys.exit(1 if holes else 0)
