# vol3-ktls: kernel TLS (kTLS) sessions and their keys from Linux memory.
#   linux.ktls.Sessions  every TCP socket with the "tls" ULP: version, cipher, TX/RX offload mode and the exact
#                        `tcp-ulp-tls ...` text `ss -tie` prints for it
#   linux.ktls.Keys      key, salt, IV and record sequence of each direction, as getsockopt(SOL_TLS) would return
#                        them; --pcap decrypts a capture of the same connections with those keys
# Copyright 2026 Alan De Bortolo, Design Master Solutions LLC. Licensed under the Volatility Software License 1.0.

import hashlib
import logging
import os
import sys
from typing import Dict, Iterator, List, Optional

from volatility3.framework import exceptions, interfaces, objects, renderers
from volatility3.framework.configuration import requirements
from volatility3.framework.objects import utility
from volatility3.plugins.linux import lsof, pslist, sockstat

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ktls_lib as L  # noqa: E402

vollog = logging.getLogger(__name__)


class Reader:
    """Finds the tls_context of every kTLS socket and reads it into plain dicts.
    Path: task -> fd -> socket -> sock -> inet_connection_sock.icsk_ulp_ops (name "tls") -> icsk_ulp_data."""

    def __init__(self, context: interfaces.context.ContextInterface, kernel_name: str):
        self.context = context
        self.kernel_name = kernel_name
        self.vmlinux = context.modules[kernel_name]
        self.layer = context.layers[self.vmlinux.layer_name]
        t = self.vmlinux.get_type
        self.inode_off = t("socket_alloc").relative_child_offset("vfs_inode") - \
            t("socket_alloc").relative_child_offset("socket")
        self.has_nopad = t("tls_context").has_member("rx_no_pad")
        self.has_zc = t("tls_context").has_member("zerocopy_sendfile")

    def registered_ulps(self) -> Optional[List[str]]:
        """Names in tcp_ulp_list (what tcp_register_ulp() added: "tls" once the module is loaded), None if unknown."""
        if not self.vmlinux.has_symbol("tcp_ulp_list"):
            return None
        head = self.vmlinux.object_from_symbol("tcp_ulp_list")
        off = self.vmlinux.get_type("tcp_ulp_ops").relative_child_offset("list")
        names, node = [], int(head.next)
        while node and node != head.vol.offset and len(names) < 64:
            names.append(utility.array_to_string(self.obj("tcp_ulp_ops", node - off).name))
            node = int(self.obj("list_head", node).next)
        return names

    def obj(self, type_name: str, addr: int):
        return self.vmlinux.object(object_type=type_name, offset=addr, absolute=True)

    def read(self, addr: int, n: int) -> bytes:
        return self.layer.read(addr, n) if n else b""

    def sockets(self, filter_func) -> Iterator[Dict]:
        for task, netns, fd, family, _type, proto, (isk, stat, _) in sockstat.Sockstat.list_sockets(
                self.context, self.kernel_name, filter_func):
            if family not in ("AF_INET", "AF_INET6") or proto != "TCP":
                continue
            try:
                d = self.session(isk)
            except exceptions.InvalidAddressException as e:
                vollog.warning(f"pid {task.tgid} fd {fd}: unreadable kTLS state: {e}")
                continue
            if d is None:
                continue
            src, sport, dst, dport, state = stat
            d.update(netns=int(netns) if isinstance(netns, int) else -1, pid=int(task.tgid),
                     comm=utility.array_to_string(task.comm), fd=int(fd), local_addr=str(src), local_port=int(sport),
                     remote_addr=str(dst), remote_port=int(dport), state=str(state))
            yield d

    def session(self, isk) -> Optional[Dict]:
        icsk = self.obj("inet_connection_sock", isk.vol.offset)
        ops = int(icsk.icsk_ulp_ops)
        if not ops or utility.array_to_string(self.obj("tcp_ulp_ops", ops).name) != "tls":
            return None
        addr = int(icsk.icsk_ulp_data)
        if not addr:
            return None
        ctx = self.obj("tls_context", addr)
        d = {"ctx": addr, "version": int(ctx.prot_info.version), "cipher": int(ctx.prot_info.cipher_type),
             "tx_conf": int(ctx.tx_conf), "rx_conf": int(ctx.rx_conf),
             "zc": bool(self.has_zc and int(ctx.zerocopy_sendfile)),
             "nopad": bool(self.has_nopad and int(ctx.rx_no_pad)), "ino": 0}
        sk_socket = int(self.obj("sock", isk.vol.offset).sk_socket)
        if sk_socket:
            d["ino"] = int(self.obj("inode", sk_socket + self.inode_off).i_ino)
        d["dirs"] = [self.direction(ctx, tx) for tx, conf in ((True, d["tx_conf"]), (False, d["rx_conf"])) if conf]
        return d

    def direction(self, ctx, tx: bool) -> Dict:
        """Key material of one direction, the way do_tls_getsockopt_conf() returns it: key and salt from
        crypto_send/crypto_recv, IV and record sequence from the live cipher_context (tx/rx). The IV and rec_seq
        kept in crypto_info are the setsockopt values, until a getsockopt copies the live ones over them."""
        info = (ctx.crypto_send if tx else ctx.crypto_recv).info
        cctx = ctx.tx if tx else ctx.rx
        d = {"dir": "tx" if tx else "rx", "version": int(info.version), "cipher": int(info.cipher_type)}
        spec = L.CIPHERS.get(d["cipher"])
        if not spec:
            d["error"] = f"unknown cipher type {d['cipher']}"
            return d
        _name, struct_name, klen, ivlen, slen = spec
        if not self.vmlinux.has_type(struct_name):
            d["error"] = f"{struct_name} is not in this kernel's ISF (cipher not supported by this kernel)"
            return d
        c = self.obj(struct_name, info.vol.offset)
        d["key"] = self.read(c.key.vol.offset, klen)
        d["salt"] = self.read(c.salt.vol.offset, slen) if slen else b""
        d["info_iv"] = self.read(c.iv.vol.offset, ivlen)
        d["info_seq"] = int.from_bytes(self.read(c.rec_seq.vol.offset, L.REC_SEQ_SIZE), "big")
        # 6.1 and older: char *iv, *rec_seq (iv buffer = salt || iv); 6.12: arrays inside cipher_context
        iv, seq = cctx.iv, cctx.rec_seq
        iv_addr = int(iv) if isinstance(iv, objects.Pointer) else iv.vol.offset
        seq_addr = int(seq) if isinstance(seq, objects.Pointer) else seq.vol.offset
        if iv_addr and seq_addr:
            d["iv"] = self.read(iv_addr + slen, ivlen)
            d["seq"] = int.from_bytes(self.read(seq_addr, L.REC_SEQ_SIZE), "big")
        else:  # cipher_context not set up (offload not finished): fall back to the setsockopt values
            d["iv"], d["seq"] = d["info_iv"], d["info_seq"]
        return d


def _requirements():
    return [
        requirements.ModuleRequirement(name="kernel", description="Linux kernel", architectures=["Intel32", "Intel64"]),
        requirements.VersionRequirement(name="sockstat", component=sockstat.Sockstat, version=(3, 0, 0)),
        requirements.VersionRequirement(name="lsof", component=lsof.Lsof, version=(2, 0, 0)),
        requirements.VersionRequirement(name="pslist", component=pslist.PsList, version=(4, 0, 0)),
        requirements.ListRequirement(name="pid", element_type=int, optional=True,
                                     description="Only the sockets of these process IDs"),
    ]


HEAD = [("NetNS", int), ("PID", int), ("Comm", str), ("FD", int), ("Inode", int), ("Local", str), ("Remote", str)]


class _Base(interfaces.plugins.PluginInterface):
    _required_framework_version = (2, 0, 0)
    _version = (1, 0, 0)

    def sockets(self) -> List[Dict]:
        if not self.context.modules[self.config["kernel"]].has_type("tls_context"):
            vollog.error("the ISF has no tls_context: this kernel has no kernel TLS (CONFIG_TLS), or the ISF was "
                         "built without its types; see the README, 'Building the ISF'")
            return []
        r = Reader(self.context, self.config["kernel"])
        rows = list(r.sockets(pslist.PsList.create_pid_filter(self.config.get("pid"))))
        if not rows:
            ulps = r.registered_ulps()
            if ulps is not None and "tls" not in ulps:
                vollog.warning(f"no \"tls\" in tcp_ulp_list (registered ULPs: {", ".join(ulps) or "none"}): the tls "
                               "module is not loaded or the kernel has no CONFIG_TLS, so no kTLS socket can exist")
        return rows

    @staticmethod
    def head(d) -> tuple:
        return (d["netns"], d["pid"], d["comm"], d["fd"], d["ino"], f"{d['local_addr']}:{d['local_port']}",
                f"{d['remote_addr']}:{d['remote_port']}")


class Sessions(_Base):
    """Kernel TLS sockets: version, cipher, TX/RX mode (sw, hw, hw-record) and the `ss -tie` tcp-ulp-tls text."""

    @classmethod
    def get_requirements(cls):
        return _requirements()

    def _generator(self):
        for d in self.sockets():
            yield 0, self.head(d) + (d["state"], L.version_name(d["version"]), L.cipher_name(d["cipher"]),
                                     L.CONF.get(d["tx_conf"], str(d["tx_conf"])),
                                     L.CONF.get(d["rx_conf"], str(d["rx_conf"])),
                                     L.ss_line(d["version"], d["cipher"], d["tx_conf"], d["rx_conf"], d["zc"],
                                               d["nopad"]))

    def run(self):
        return renderers.TreeGrid(HEAD + [("State", str), ("Version", str), ("Cipher", str), ("TxConf", str),
                                          ("RxConf", str), ("SsLine", str)], self._generator())


class Keys(_Base):
    """Key, salt, IV and record sequence number of every kTLS direction (what getsockopt(SOL_TLS, TLS_TX/TLS_RX)
    returns); --pcap decrypts the application data of those connections in a capture."""

    @classmethod
    def get_requirements(cls):
        return _requirements() + [
            requirements.ListRequirement(name="pcap", element_type=str, optional=True,
                                         description="pcap/pcapng capture(s) of these connections: decrypt them "
                                                     "and write the plaintext of each direction"),
        ]

    def _keys(self):
        for d in self.sockets():
            for k in d["dirs"]:
                err = k.get("error")
                yield 0, self.head(d) + (
                    k["dir"], L.version_name(k["version"]), L.cipher_name(k["cipher"]),
                    "-" if err else k["key"].hex(), "-" if err else (k["salt"].hex() or "-"),
                    "-" if err else k["iv"].hex(), "-" if err else f"{k['seq']:016x}", err or "-")

    def _decrypt(self, captures):
        flows = {}
        for path in captures:
            with open(path, "rb") as f:
                for flow, data in L.streams(f.read()).items():
                    flows.setdefault(flow, (os.path.basename(path), data))
        for d in self.sockets():
            for k in d["dirs"]:
                local, remote = (d["local_addr"], d["local_port"]), (d["remote_addr"], d["remote_port"])
                flow = (local + remote) if k["dir"] == "tx" else (remote + local)
                name = f"{flow[0]}:{flow[1]}>{flow[2]}:{flow[3]}"
                if k.get("error") or flow not in flows:
                    yield 0, self.head(d) + (k["dir"], name, "-", 0, 0, -1, 0, "-", k.get("error") or "not in capture")
                    continue
                cap, data = flows[flow]
                try:
                    r = L.decrypt_stream(data, k["version"], k["cipher"], k["key"], k["salt"], k["iv"],
                                         L.seq_candidates(k["seq"], k["info_seq"], len(L.records(data))))
                except ValueError as e:
                    yield 0, self.head(d) + (k["dir"], name, cap, 0, 0, -1, 0, "-", str(e))
                    continue
                if r["first_seq"] is None:
                    yield 0, self.head(d) + (k["dir"], name, cap, r["records"], 0, -1, 0, "-",
                                             "no record authenticates with this key")
                    continue
                fname = f"ktls-pid{d['pid']}-fd{d['fd']}-{k['dir']}.bin"
                with self.open(fname) as f:
                    f.write(r["data"])
                    fname = f.preferred_filename
                yield 0, self.head(d) + (k["dir"], name, cap, r["records"], r["opened"], r["first_seq"],
                                         len(r["data"]), hashlib.sha256(r["data"]).hexdigest(), fname)

    def run(self):
        captures = self.config.get("pcap")
        if captures:
            return renderers.TreeGrid(HEAD + [("Dir", str), ("Flow", str), ("Capture", str), ("Records", int),
                                              ("Opened", int), ("FirstRecSeq", int), ("Bytes", int),
                                              ("SHA256", str), ("File", str)], self._decrypt(captures))
        return renderers.TreeGrid(HEAD + [("Dir", str), ("Version", str), ("Cipher", str), ("Key", str),
                                          ("Salt", str), ("IV", str), ("RecSeq", str), ("Note", str)], self._keys())
