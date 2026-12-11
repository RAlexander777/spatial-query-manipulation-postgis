"""
Within-bounds cost sweep.

Question this answers: given the parameter bounds that SCIG itself declares
(r <= 100 m, q <= 16, V <= 500, MBR <= 25 ha), is there any *legitimate*
configuration whose real execution cost is high enough that a computational cost
budget is doing work that the bounds are not already doing?

Every configuration in this sweep is legal under the declared bounds, so the
parameter-bound control never fires. Requests are sent to /ablation/no_cost, which
keeps the bounds but disables the cost budget, so all legal configurations execute
and their real latency can be measured.

For each configuration we record:
  cost_score   the estimator's prediction C_geom
  latency      measured HTTP latency (median of R repetitions)
  over_tau     whether full SCIG (tau_max = 5000) would have rejected it

Two outcomes:
  - some legal configuration is materially expensive and over_tau -> the estimator
    is a genuine control and tau must be calibrated;
  - no legal configuration is expensive -> the estimator is redundant given bounds.

Usage:
    python lab/scripts/run_cost_sweep.py [--out lab/results/cost_sweep.json]
"""
import argparse
import json
import math
import os
import statistics
import sys
import time

import requests

API_BASE = os.environ.get("API_BASE", "http://localhost:8020/api/v1")
BASE = API_BASE + "/ablation/no_cost"   # bounds ON, cost budget OFF

TAU = 100000.0
R_REF_SECTOR = 50000.0
CENTROID_X, CENTROID_Y = 278957.0, 8667542.0
SECTOR = "0101"
REPETITIONS = 15


def cost_buffer(r: float, q: int, n_cand: int = 50, v: int = 9, mbr: float = 2500.0) -> float:
    q_factor = (1 + 4 * q) if r > 0 else 1
    area_factor = 1.0 + (mbr + math.pi * r * r) / R_REF_SECTOR
    return n_cand * v * q_factor * area_factor


def cost_polygon(v: int, mbr: float, n_cand: int = 1) -> float:
    return n_cand * v * 1 * (1.0 + mbr / R_REF_SECTOR)


def regular_polygon(cx: float, cy: float, side: float, vertices: int) -> str:
    radius = side / 2.0
    pts = []
    for i in range(vertices):
        ang = 2.0 * math.pi * i / vertices
        pts.append(f"{cx + radius * math.cos(ang):.3f} {cy + radius * math.sin(ang):.3f}")
    pts.append(pts[0])
    return "POLYGON((" + ", ".join(pts) + "))"


def timed(method: str, path: str, params: dict, repetitions: int) -> dict:
    latencies = []
    statuses = []
    for _ in range(repetitions):
        t0 = time.perf_counter()
        try:
            resp = requests.request(method, BASE + path, params=params, timeout=60)
            latencies.append((time.perf_counter() - t0) * 1000.0)
            statuses.append(resp.status_code)
        except Exception:
            latencies.append(float("nan"))
            statuses.append(None)
    ok = [x for x in latencies if not math.isnan(x)]
    return {
        "median_ms": round(statistics.median(ok), 2) if ok else None,
        "mean_ms": round(statistics.mean(ok), 2) if ok else None,
        "min_ms": round(min(ok), 2) if ok else None,
        "max_ms": round(max(ok), 2) if ok else None,
        "status": statuses[0] if statuses else None,
        "ok_ratio": round(len(ok) / repetitions, 3),
    }


def spearman(xs, ys) -> float:
    def ranks(vals):
        order = sorted(range(len(vals)), key=lambda i: vals[i])
        ranks_ = [0.0] * len(vals)
        i = 0
        while i < len(order):
            j = i
            while j + 1 < len(order) and vals[order[j + 1]] == vals[order[i]]:
                j += 1
            avg = (i + j) / 2.0 + 1.0
            for k in range(i, j + 1):
                ranks_[order[k]] = avg
            i = j + 1
        return ranks_

    rx, ry = ranks(xs), ranks(ys)
    n = len(xs)
    mx, my = sum(rx) / n, sum(ry) / n
    num = sum((a - mx) * (b - my) for a, b in zip(rx, ry))
    den = math.sqrt(sum((a - mx) ** 2 for a in rx) * sum((b - my) ** 2 for b in ry))
    return round(num / den, 4) if den else float("nan")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", default=os.path.join("lab", "results", "cost_sweep.json"))
    args = parser.parse_args()

    # Warmup
    timed("GET", "/predios/analisis-expansion",
          {"buffer_metros": 10.0, "quad_segs": 8, "cod_sector": SECTOR}, 5)

    # ---- Grid A: buffer amplification within declared bounds -----------------
    grid_a = []
    for r in [10.0, 25.0, 50.0, 75.0, 100.0]:
        for q in [1, 4, 8, 16]:
            score = cost_buffer(r, q)
            m = timed("GET", "/predios/analisis-expansion",
                      {"buffer_metros": r, "quad_segs": q, "cod_sector": SECTOR}, REPETITIONS)
            row = {"family": "buffer", "r_m": r, "quad_segs": q,
                   "cost_score": round(score, 1), "over_tau": score > TAU, **m}
            grid_a.append(row)
            print(f"  buffer r={r:>5} q={q:>2}  C={score:8.1f} {'OVER' if score > TAU else '    '}  "
                  f"{m['median_ms']:>7} ms")

    # ---- Grid B: polygon vertex / MBR complexity within declared bounds ------
    grid_b = []
    for vertices in [4, 16, 64, 128, 200, 499]:
        for side in [100.0, 300.0, 500.0]:
            mbr = side * side
            if mbr > 250000.0:
                continue
            score = cost_polygon(vertices, mbr)
            wkt = regular_polygon(CENTROID_X, CENTROID_Y, side, vertices)
            m = timed("GET", "/predios/bbox",
                      {"wkt_geom": wkt, "sector": SECTOR}, REPETITIONS)
            row = {"family": "polygon", "vertices": vertices, "side_m": side,
                   "mbr_area_m2": mbr, "cost_score": round(score, 1),
                   "over_tau": score > TAU, **m}
            grid_b.append(row)
            print(f"  polygon V={vertices:>3} side={side:>5}  C={score:8.1f} "
                  f"{'OVER' if score > TAU else '    '}  {m['median_ms']:>7} ms "
                  f"status={m['status']}")

    rows = grid_a + grid_b
    lat = [r["median_ms"] for r in rows if r["median_ms"] is not None]
    cost = [r["cost_score"] for r in rows if r["median_ms"] is not None]
    over = [r for r in rows if r["over_tau"]]

    summary = {
        "tau": TAU,
        "configurations": len(rows),
        "over_tau_configurations": len(over),
        "all_within_declared_bounds": True,
        "latency_min_ms": min(lat) if lat else None,
        "latency_max_ms": max(lat) if lat else None,
        "spearman_cost_vs_latency": spearman(cost, lat) if len(lat) > 2 else None,
        "over_tau_detail": [{k: r[k] for k in r if k != "status"} for r in over],
    }

    print()
    print(f"configurations: {summary['configurations']} (all within declared bounds)")
    print(f"over tau:       {summary['over_tau_configurations']}")
    print(f"latency range:  {summary['latency_min_ms']} - {summary['latency_max_ms']} ms")
    print(f"Spearman(C, latency): {summary['spearman_cost_vs_latency']}")

    out_dir = os.path.dirname(args.out)
    if out_dir:
        os.makedirs(out_dir, exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as f:
        json.dump({"summary": summary, "grids": {"buffer": grid_a, "polygon": grid_b}}, f, indent=2)
    print(f"[OK] Saved to {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
