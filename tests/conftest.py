import base64
import json
import os
import re
import subprocess
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "plugins", "linux"))

KVER = os.environ.get("KVER", "6.1.0-54-cloud-amd64")
SERIAL = os.path.join(ROOT, "sample", "expected", f"serial-{KVER}.log")
WORK = os.environ.get("KTLS_WORK", os.path.join(ROOT, "sample", "work"))
ELF = os.path.join(WORK, f"ktls-{KVER}.elf")
VOL = os.path.join(ROOT, ".venv", "bin", "vol")
PLUGINS = os.environ.get("KTLS_PLUGINS", os.path.join(ROOT, "plugins"))  # tests/sabotage.py points it elsewhere
needs_sample = pytest.mark.skipif(not os.path.exists(ELF), reason="memory sample not built/downloaded")
# Debian 11 kernels have no CONFIG_TLS: the guest prints "TRUTH no-ktls" and test_unsupported.py covers that sample
KTLS = not any(x.startswith("TRUTH no-ktls") for x in open(SERIAL, encoding="utf-8", errors="replace"))
needs_ktls = pytest.mark.skipif(not KTLS, reason="kernel without kTLS, see test_unsupported.py")


def truth_lines():
    """TRUTH lines the guest printed before the dump, without the prefix and the console's \\r."""
    return [x.rstrip("\r\n")[6:] for x in open(SERIAL, encoding="utf-8", errors="replace") if x.startswith("TRUTH ")]


def kv(line):
    return dict(re.findall(r"(\w+)=(\S+)", line))


def tagged(tag):
    return [kv(x) for x in truth_lines() if x.startswith(tag + " ")]


def ss_truth():
    """{socket inode: 'tcp-ulp-tls ...'} from `ss -tiepnH` in each namespace. ss prints two lines per socket: the
    first has ino:<n>, the second (tcp info) ends with the ULP text."""
    out, ino = {}, None
    for x in truth_lines():
        m = re.match(r"ss ns=\w+ \|(.*)$", x)
        if not m:
            continue
        line = m.group(1)
        i = re.search(r"\bino:(\d+)", line)
        if i:
            ino = int(i.group(1))
        u = re.search(r"(tcp-ulp-tls.*?)\s*$", line)
        if u and ino is not None:
            out[ino] = u.group(1)
    return out


def pcaps():
    """{ns: capture bytes} rebuilt from the base64 the guest printed (sha256 checked against its own)."""
    import hashlib
    b64, sums = {}, {}
    for x in truth_lines():
        m = re.match(r"pcap ns=(\w+) \|(.*)$", x)
        if m:
            b64.setdefault(m.group(1), []).append(m.group(2))
        m = re.match(r"pcapsha256 ns=(\w+) ([0-9a-f]{64})$", x)
        if m:
            sums[m.group(1)] = m.group(2)
    out = {ns: base64.b64decode("".join(v)) for ns, v in b64.items()}
    for ns, data in out.items():
        assert hashlib.sha256(data).hexdigest() == sums[ns], f"capture of {ns} damaged in the serial log"
    return out


def sha256s():
    """{payload name (C1-c2s...): sha256} as the guest computed them."""
    out = {}
    for x in truth_lines():
        m = re.match(r"sha256 ([0-9a-f]{64})  (\S+)$", x)
        if m:
            out[m.group(2)] = m.group(1)
    return out


def write_pcaps(tmp):
    paths = []
    for ns, data in sorted(pcaps().items()):
        p = os.path.join(str(tmp), f"{ns}.pcap")
        open(p, "wb").write(data)
        paths.append(p)
    return paths


def vol_full(plugin, *args, out_dir=None):
    """(rows, stderr) of a plugin run with the JSON renderer."""
    cmd = [VOL, "-q", "-r", "json", "-p", PLUGINS, "-s", os.path.join(WORK, "isf"), "-f", ELF]
    if out_dir:
        cmd += ["-o", str(out_dir)]
    r = subprocess.run(cmd + [plugin, *args], capture_output=True, text=True, check=True)
    return json.loads(r.stdout[r.stdout.index("["):]), r.stderr


def vol(plugin, *args, out_dir=None):
    return vol_full(plugin, *args, out_dir=out_dir)[0]
