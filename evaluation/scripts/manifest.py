"""Write evaluation/raw/MANIFEST.json: SHA-256, size and git status of every
raw file. Files over the size limit are kept out of git (.gitignore) and
listed with `committed: false` and where they are stored, so the hash still
pins exactly which bytes the results came from.

    python evaluation/scripts/manifest.py [--limit-mb 20] [--store DESCRIPTION]
"""
import argparse
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

RAW = Path(__file__).resolve().parents[1] / "raw"


def sha256(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for c in iter(lambda: f.read(1 << 20), b""):
            h.update(c)
    return h.hexdigest()


ap = argparse.ArgumentParser()
ap.add_argument("--limit-mb", type=float, default=20)
ap.add_argument("--store", default="Member 3's machine, evaluation/raw/ (not in git)")
a = ap.parse_args()
files, big = {}, []
for p in sorted(RAW.rglob("*")):
    if not p.is_file() or p.name in ("MANIFEST.json", ".gitignore") or "pcap_decomposed" in p.parts:
        continue
    rel = p.relative_to(RAW).as_posix()
    size = p.stat().st_size
    # Server-side captures carry the measuring network's public IP in every
    # packet and the repo is public: kept out of git like oversized files
    # (their decomposition, which keeps only ports, is committed).
    private = rel.startswith("pcap/") and rel.endswith("-server.pcap")
    committed = size <= a.limit_mb * 1e6 and not private
    files[rel] = {"sha256": sha256(p), "bytes": size, "committed": committed}
    if not committed:
        files[rel]["stored"] = a.store
        files[rel]["why_not_in_git"] = "public IP in packets" if private else "size"
        big.append(rel)
(RAW / "MANIFEST.json").write_text(json.dumps(
    {"generated": datetime.now(timezone.utc).isoformat(timespec="seconds"), "files": files}, indent=1) + "\n")
(RAW / ".gitignore").write_text("".join(f"/{r}\n" for r in big))
print(f"{len(files)} files, {len(big)} kept out of git")
