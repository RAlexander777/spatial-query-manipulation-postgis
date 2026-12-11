"""Measure the re-founded V4: caller-controlled candidate cardinality.

Compares, at the largest dataset scale, the same well-formed request with a default
candidate count and with an attacker-supplied one, across the three postures.
"""
import json
import os
import statistics
import subprocess
import sys
import time

import requests

API = os.environ.get("API_BASE", "http://localhost:8020/api/v1")
SECTOR = "0101"
REPS = 5


def seed(scale, container="catastro_sqli_api"):
    subprocess.run(["docker", "exec", container, "python", "scripts/seed_data.py",
                    "--scale", str(scale)], check=True, capture_output=True, text=True)


def timeit(url, params):
    samples, statuses = [], []
    for _ in range(REPS):
        t0 = time.perf_counter()
        r = requests.get(url, params=params, timeout=120)
        samples.append((time.perf_counter() - t0) * 1000.0)
        statuses.append(r.status_code)
    return {"median_ms": round(statistics.median(samples), 2),
            "status": statuses[0],
            "all_same_status": len(set(statuses)) == 1}


def main():
    results = {}
    for scale in (487, 25000):
        seed(scale)
        print(f"\nN={scale}")
        row = {}
        for posture, prefix in (("A_vulnerable", "/vulnerable"),
                                ("B_orm_only", "/ablation/orm_only"),
                                ("C_scig", "/ablation/scig_full")):
            base = API + prefix + "/predios/analisis-expansion"
            default = timeit(base, {"buffer_metros": 100, "quad_segs": 16,
                                    "limite": 50, "cod_sector": SECTOR})
            attack = timeit(base, {"buffer_metros": 100, "quad_segs": 16,
                                   "limite": 25000})
            row[posture] = {"limite_50": default, "limite_25000": attack}
            print(f"   {posture:<14} limite=50 {default['median_ms']:>9} ms "
                  f"({default['status']})   limite=25000 {attack['median_ms']:>9} ms "
                  f"({attack['status']})")
        results[str(scale)] = row

    seed(487)
    out = os.path.join("lab", "results", "cardinality_dos.json")
    os.makedirs(os.path.dirname(out), exist_ok=True)
    with open(out, "w", encoding="utf-8") as f:
        json.dump(results, f, indent=2)
    print(f"\n[OK] Saved {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
