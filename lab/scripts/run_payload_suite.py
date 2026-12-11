"""
Executes the payload corpus against every posture and reports rates with intervals.

For each attack set (development, held-out) and each posture, a payload counts as
blocked only when a guard mechanism refuses it with HTTP 422. A 200 or 5xx means the
request reached the database. Legitimate requests count as false positives when they
are refused.

Run with the lab up and seeded:
    python lab/scripts/run_payload_suite.py
"""
import argparse
import json
import os
import sys

import requests

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from stats_utils import wilson_ci

API_BASE = os.environ.get("API_BASE", "http://localhost:8020/api/v1")

POSTURES = [
    ("POSTURE_B_ORM_ONLY", "/ablation/orm_only"),
    ("SCIG_FULL", "/mitigated"),
]

VECTORS = ["V1", "V2", "V3", "V4", "V5", "V6"]


def call(prefix, case):
    try:
        resp = requests.request(case["method"], API_BASE + prefix + case["path"],
                                params=case["params"], timeout=120)
    except Exception as exc:
        return {"status": None, "blocked": False, "mechanism": "TRANSPORT_ERROR",
                "detail": str(exc)[:200]}

    mechanism = None
    body = None
    try:
        body = resp.json()
    except Exception:
        pass

    if resp.status_code == 422:
        detail = (body or {}).get("detail")
        if isinstance(detail, dict):
            mechanism = detail.get("mechanism", "UNSPECIFIED_422")
        elif isinstance(detail, list):
            mechanism = "REQUEST_VALIDATION"
        else:
            mechanism = "UNSPECIFIED_422"

    return {
        "status": resp.status_code,
        "blocked": resp.status_code == 422,
        "mechanism": mechanism,
        "rows": (body or {}).get("total") if isinstance(body, dict) else None,
    }


def load_corpus(directory):
    corpora = {}
    for name in ("development", "heldout", "legitimate"):
        path = os.path.join(directory, f"{name}.json")
        with open(path, encoding="utf-8") as f:
            corpora[name] = json.load(f)["cases"]
    return corpora


def run_set(prefix, cases):
    results = [dict(case_id=c["id"], vector=c["vector"], family=c["family"], **call(prefix, c))
               for c in cases]
    return results


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--corpus", default=os.path.join("lab", "payloads"))
    parser.add_argument("--out", default=os.path.join("lab", "results", "payload_suite.json"))
    args = parser.parse_args()

    corpora = load_corpus(args.corpus)
    report = {"corpora": {k: len(v) for k, v in corpora.items()}, "postures": {}}

    for posture, prefix in POSTURES:
        print(f"[posture] {posture}")
        entry = {"attack_sets": {}, "false_positives": None, "per_vector": {}}

        for set_name in ("development", "heldout"):
            rows = run_set(prefix, corpora[set_name])
            blocked = sum(1 for r in rows if r["blocked"])
            entry["attack_sets"][set_name] = {
                "n": len(rows),
                "blocked": blocked,
                "detection_rate": wilson_ci(blocked, len(rows)),
                "mechanisms": sorted({r["mechanism"] for r in rows if r["mechanism"]}),
            }
            for vec in VECTORS:
                subset = [r for r in rows if r["vector"] == vec]
                if not subset:
                    continue
                b = sum(1 for r in subset if r["blocked"])
                entry["per_vector"].setdefault(vec, {})[set_name] = {
                    "blocked": b, "n": len(subset),
                    "mechanism": sorted({r["mechanism"] for r in subset if r["mechanism"]}),
                }
            print(f"   {set_name:<12} {blocked}/{len(rows)} blocked")

        legit = run_set(prefix, corpora["legitimate"])
        rejected = [r for r in legit if not r["blocked"] and r["status"] not in (200, 201)]
        false_pos = sum(1 for r in legit if r["blocked"])
        entry["false_positives"] = {
            "n": len(legit),
            "rejected": false_pos,
            "rate": wilson_ci(false_pos, len(legit)),
            "rejected_cases": [{"id": r["case_id"], "family": r["family"],
                                "mechanism": r["mechanism"]} for r in legit if r["blocked"]],
            "errored_cases": [{"id": r["case_id"], "family": r["family"], "status": r["status"]}
                              for r in legit if not r["blocked"] and r["status"] not in (200, 201)],
        }
        print(f"   legitimate   {false_pos}/{len(legit)} rejected "
              f"(Wilson {entry['false_positives']['rate']['low']}-"
              f"{entry['false_positives']['rate']['high']})")

        report["postures"][posture] = entry

    os.makedirs(os.path.dirname(args.out), exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)
    print(f"[OK] Saved {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
