"""Decompose each handshake in a pcap into its parts, from the raw packets.

tshark (Wireshark's dissector) extracts every TCP segment on the handshake
port: timestamps, flags, sequence numbers, MSS option and raw payload bytes.
This module then reassembles each direction of each TCP stream by sequence
number (retransmitted bytes are counted once, and counted as retransmits),
splits the byte stream into protocol messages using the v1 framing
(server/PROTOCOL.md section 3: VER | TYPE | LEN u16 | PAYLOAD), and parses
the variable-length fields (`u16 length || bytes`) so the ML-KEM public key,
ciphertext and ML-DSA signature lengths come straight off the wire, for the
FIPS 203 / FIPS 204 size check.

Per handshake (one TCP stream) it reports, in milliseconds on the capture
host's clock:

  syn_rtt            SYN -> SYN/ACK (client-side capture) or SYN/ACK -> ACK
                     (server-side capture): one network round trip
  total              first SYN -> last byte of ServerFinish
  wire_minus_syn_rtt total - syn_rtt
  hello_exchange     ClientHello first byte -> ServerHello last byte
  client_gap         ServerHello last byte -> ClientFinish first byte
                     (client decapsulate + verify + tag, seen from the wire)
  finish_exchange    ClientFinish first byte -> ServerFinish last byte
  server_hello_proc  (server-side capture only) ClientHello last byte in ->
                     ServerHello first byte out: encapsulate + sign
  server_finish_proc (server-side capture only) ClientFinish last byte in ->
                     ServerFinish first byte out: verify tag + install PSK
  sh_spread          ServerHello first -> last segment, a cwnd-limited second
                     flight would show up here as about one RTT
plus bytes, data segments and retransmitted segments per message, and the
handshake's MSS.

    python evaluation/analysis/pcap_decompose.py PCAP --port 51821 [--side client|server]
"""
from __future__ import annotations

import argparse
import json
import shutil
import subprocess
from collections import defaultdict
from pathlib import Path

TSHARK_CANDIDATES = ("tshark", "/Applications/Wireshark.app/Contents/MacOS/tshark")
MSG_NAMES = {0x01: "ClientHello", 0x02: "ServerHello", 0x03: "ClientFinish", 0x04: "ServerFinish",
             0x05: "RekeyRequest", 0xEE: "Error"}
FIELDS = ["frame.time_epoch", "ip.src", "ip.dst", "tcp.srcport", "tcp.dstport", "tcp.stream",
          "tcp.flags.syn", "tcp.flags.ack", "tcp.flags.fin", "tcp.flags.reset", "tcp.len",
          "tcp.seq_raw", "tcp.options.mss_val", "tcp.payload", "tshark.version"]

# FIPS 203 Table 3 (ek, ct) and FIPS 204 Table 2 (ML-DSA-65 signature).
FIPS_SIZES = {
    0x00: {"name": "ML-KEM-512", "ek": 800, "ct": 768},
    0x01: {"name": "ML-KEM-768", "ek": 1184, "ct": 1088},
    0x02: {"name": "ML-KEM-1024", "ek": 1568, "ct": 1568},
}
ML_DSA_65_SIG = 3309
X25519_PUB = 32


def tshark() -> str:
    for c in TSHARK_CANDIDATES:
        if shutil.which(c) or Path(c).exists():
            return c
    raise RuntimeError("tshark not found (install Wireshark)")


def tshark_version() -> str:
    out = subprocess.run([tshark(), "--version"], capture_output=True, text=True).stdout
    return out.splitlines()[0] if out else "unknown"


def read_segments(pcap: Path, port: int) -> list[dict]:
    cmd = [tshark(), "-r", str(pcap), "-Y", f"tcp.port == {port}", "-T", "fields",
           "-E", "separator=\t", "-E", "occurrence=f"]
    for f in FIELDS[:-1]:
        cmd += ["-e", f]
    out = subprocess.run(cmd, capture_output=True, text=True, check=True).stdout
    segs = []
    for line in out.splitlines():
        p = line.split("\t")
        p += [""] * (len(FIELDS) - 1 - len(p))
        segs.append({
            "t": float(p[0]), "src": p[1], "dst": p[2], "sport": int(p[3]), "dport": int(p[4]),
            "stream": int(p[5]), "syn": p[6] in ("1", "True"), "ack": p[7] in ("1", "True"),
            "fin": p[8] in ("1", "True"), "rst": p[9] in ("1", "True"), "len": int(p[10] or 0),
            "seq": int(p[11] or 0), "mss": int(p[12]) if p[12] else None,
            "payload": bytes.fromhex(p[13].replace(":", "")) if p[13] else b"",
        })
    return segs


def _reassemble(segs: list[dict], isn: int):
    """Byte stream for one direction + per-byte arrival time, first copy wins.
    Returns (bytes, times, data_segments, retransmitted_segments)."""
    buf: dict[int, tuple[int, float]] = {}
    data, retrans = 0, 0
    for s in segs:
        if not s["len"]:
            continue
        off = (s["seq"] - isn - 1) % (1 << 32)
        new = False
        for k, b in enumerate(s["payload"]):
            if off + k not in buf:
                buf[off + k] = (b, s["t"])
                new = True
        data += 1
        retrans += 0 if new else 1
    if not buf:
        return b"", [], data, retrans
    n = max(buf) + 1
    stream = bytes(buf[i][0] if i in buf else 0 for i in range(n))
    times = [buf[i][1] if i in buf else None for i in range(n)]
    return stream, times, data, retrans


def _seg_count(segs: list[dict], isn: int, lo: int, hi: int) -> int:
    c = 0
    for s in segs:
        if s["len"]:
            off = (s["seq"] - isn - 1) % (1 << 32)
            if off < hi and off + s["len"] > lo:
                c += 1
    return c


def _fields(payload: bytes, layout: list[tuple[str, int | None]]) -> dict:
    """layout: (name, fixed size) or (name, None) for a u16-length-prefixed field."""
    out, i = {}, 0
    for name, size in layout:
        if size is None:
            ln = int.from_bytes(payload[i:i + 2], "big")
            out[name] = ln
            i += 2 + ln
        else:
            i += size
    out["_consumed"] = i
    return out


LAYOUT = {
    0x01: [("algo", 1), ("client_nonce", 32), ("client_wg_pubkey", 32), ("client_x25519_pub", None),
           ("client_mlkem_pub", None)],
    0x02: [("algo", 1), ("session_id", 16), ("server_nonce", 32), ("server_x25519_pub", None),
           ("mlkem_ciphertext", None), ("signature", None)],
}


def _messages(stream: bytes, times: list):
    msgs, i = [], 0
    while i + 4 <= len(stream):
        ver, typ, ln = stream[i], stream[i + 1], int.from_bytes(stream[i + 2:i + 4], "big")
        end = i + 4 + ln
        if end > len(stream):
            break
        payload = stream[i + 4:end]
        m = {"type": MSG_NAMES.get(typ, hex(typ)), "type_code": typ, "ver": ver, "bytes": 4 + ln,
             "off": i, "end": end, "t_first": times[i], "t_last": times[end - 1]}
        if typ in LAYOUT:
            m["fields"] = _fields(payload, LAYOUT[typ])
            m["algo"] = payload[0]
        msgs.append(m)
        i = end
    return msgs


def decompose(pcap: Path, port: int, side: str) -> list[dict]:
    segs = read_segments(pcap, port)
    by_stream = defaultdict(list)
    for s in segs:
        by_stream[s["stream"]].append(s)
    results = []
    for sid, ss in sorted(by_stream.items()):
        syn = next((s for s in ss if s["syn"] and not s["ack"]), None)
        synack = next((s for s in ss if s["syn"] and s["ack"]), None)
        if syn is None or synack is None:
            continue
        cli = (syn["src"], syn["sport"])
        c2s = [s for s in ss if (s["src"], s["sport"]) == cli]
        s2c = [s for s in ss if (s["src"], s["sport"]) != cli]
        ack3 = next((s for s in c2s if s["ack"] and not s["syn"] and s["t"] >= synack["t"]), None)
        cs, ct, cdata, cre = _reassemble(c2s, syn["seq"])
        sv, st, sdata, sre = _reassemble(s2c, synack["seq"])
        cm, sm = _messages(cs, ct), _messages(sv, st)
        byname = {m["type"]: m for m in cm + sm}
        ch, sh = byname.get("ClientHello") or byname.get("RekeyRequest"), byname.get("ServerHello")
        cf, sf = byname.get("ClientFinish"), byname.get("ServerFinish")
        ms = lambda a, b: (b - a) * 1e3 if a is not None and b is not None else None  # noqa: E731
        syn_rtt = ms(syn["t"], synack["t"]) if side == "client" else ms(synack["t"], ack3["t"] if ack3 else None)
        r = {
            "stream": sid, "side": side, "client": f"{cli[0]}:{cli[1]}", "t_syn": syn["t"],
            "mss_client": syn["mss"], "mss_server": synack["mss"],
            "complete": all(x is not None for x in (ch, sh, cf, sf)),
            "error": "Error" in byname,
            "syn_rtt": syn_rtt,
            "c2s_data_segments": cdata, "c2s_retrans_segments": cre,
            "s2c_data_segments": sdata, "s2c_retrans_segments": sre,
        }
        if r["complete"]:
            r.update({
                "total": ms(syn["t"], sf["t_last"]),
                "hello_exchange": ms(ch["t_first"], sh["t_last"]),
                "client_gap": ms(sh["t_last"], cf["t_first"]),
                "finish_exchange": ms(cf["t_first"], sf["t_last"]),
                "sh_spread": ms(sh["t_first"], sh["t_last"]),
                "ch_to_sf_first": ms(ch["t_first"], sf["t_first"]),
            })
            r["wire_minus_syn_rtt"] = r["total"] - syn_rtt if syn_rtt is not None else None
            if side == "server":
                r["server_hello_proc"] = ms(ch["t_last"], sh["t_first"])
                r["server_finish_proc"] = ms(cf["t_last"], sf["t_first"])
            algo = sh.get("algo")
            fips = FIPS_SIZES.get(algo, {})
            r["level"] = fips.get("name")
            r["msgs"] = {}
            for m, seg_src, isn in ((ch, c2s, syn["seq"]), (sh, s2c, synack["seq"]),
                                    (cf, c2s, syn["seq"]), (sf, s2c, synack["seq"])):
                r["msgs"][m["type"]] = {"bytes": m["bytes"], "segments": _seg_count(seg_src, isn, m["off"], m["end"])}
            f_ch, f_sh = ch["fields"], sh["fields"]
            r["wire_sizes"] = {
                "ek": f_ch["client_mlkem_pub"], "client_x25519": f_ch["client_x25519_pub"],
                "ct": f_sh["mlkem_ciphertext"], "server_x25519": f_sh["server_x25519_pub"],
                "sig": f_sh["signature"],
            }
            r["fips_match"] = (
                f_ch["client_mlkem_pub"] == fips.get("ek") and f_sh["mlkem_ciphertext"] == fips.get("ct")
                and f_sh["signature"] == ML_DSA_65_SIG
                and f_ch["client_x25519_pub"] == X25519_PUB and f_sh["server_x25519_pub"] == X25519_PUB
            )
            mss = synack["mss"] if side == "client" else syn["mss"]
            mss = min(x for x in (syn["mss"], synack["mss"]) if x) if (syn["mss"] or synack["mss"]) else mss
            r["sh_fits_initcwnd10"] = sh["bytes"] <= 10 * mss if mss else None
        results.append(r)
    return results


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("pcap", type=Path)
    ap.add_argument("--port", type=int, default=51821)
    ap.add_argument("--side", choices=("client", "server"), default="client")
    a = ap.parse_args()
    for r in decompose(a.pcap, a.port, a.side):
        print(json.dumps(r))


if __name__ == "__main__":
    main()
