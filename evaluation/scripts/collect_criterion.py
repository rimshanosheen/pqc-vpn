"""Copy criterion's raw per-sample files (target/criterion/**/new/sample.json:
iteration counts and total times per sample) into evaluation/raw/criterion/,
verbatim. Criterion's own estimates.json (a summary) is not copied.

    python evaluation/scripts/collect_criterion.py
"""
import shutil
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SRC, DST = ROOT / "target" / "criterion", ROOT / "evaluation" / "raw" / "criterion"
n = 0
for s in SRC.glob("**/new/sample.json"):
    rel = s.parent.parent.relative_to(SRC)
    d = DST / rel
    d.mkdir(parents=True, exist_ok=True)
    shutil.copy2(s, d / "sample.json")
    n += 1
print(f"copied {n} sample.json files to {DST}")
