"""
Engine-level calibration of the geometric cost estimator.

The HTTP-level sweep was dominated by ~6.6 ms of constant transport overhead, which
compressed the geometric signal and made the estimator look uncorrelated with real
cost. This script removes that confound: it runs EXPLAIN (ANALYZE, BUFFERS) on the
exact SQL the endpoints issue and reads the planner's own execution time.

It answers Reviewer 4's question directly: can C_geom predict or bound the real
cost of the spatial operation?

Run inside the API container:
    docker exec catastro_sqli_api python scripts/run_cost_calibration.py
"""
import json
import math
import os
import statistics
import sys

from sqlalchemy import text

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from src.config.database import engine

SECTOR = "0101"
TAU = 5000.0
A_SECTOR = 50000.0
REPETITIONS = 9
CX, CY = 278957.0, 8667542.0

BUFFER_SQL = (
    "SELECT id_lote, ST_Area(ST_Buffer(objcad_lote_gemo, {r}, {q})) "
    "FROM tg_lote WHERE cod_sector = '{sector}' LIMIT 50"
)
POLYGON_SQL = (
    "SELECT id_lote FROM tg_lote WHERE cod_sector = '{sector}' "
    "AND ST_Intersects(objcad_lote_gemo, ST_GeomFromText('{wkt}', 32718)) LIMIT 50"
)
OVERLAY_SQL = (
    "SELECT COALESCE(SUM(ST_Area(ST_Intersection("
    "ST_Buffer(a.objcad_lote_gemo, {r}, {q}), ST_Buffer(b.objcad_lote_gemo, {r}, {q})))), 0) "
    "FROM (SELECT objcad_lote_gemo FROM tg_lote WHERE cod_sector = '{sector}' "
    "ORDER BY id_lote LIMIT 20) a "
    "CROSS JOIN (SELECT objcad_lote_gemo FROM tg_lote WHERE cod_sector = '{sector}' "
    "ORDER BY id_lote LIMIT 20) b"
)


def cost_buffer(r, q, n_cand=10, v=9, mbr=2500.0):
    q_factor = (1 + 4 * q) if r > 0 else 1
    area_factor = 1.0 + (mbr + math.pi * r * r) / A_SECTOR
    return n_cand * v * q_factor * area_factor


def cost_polygon(v, mbr, n_cand=1):
    return n_cand * v * 1 * (1.0 + mbr / A_SECTOR)


def regular_polygon(vertices, side, cx=CX, cy=CY):
    r = side / 2.0
    pts = ["%.3f %.3f" % (cx + r * math.cos(2 * math.pi * i / vertices),
                          cy + r * math.sin(2 * math.pi * i / vertices))
           for i in range(vertices)]
    pts.append(pts[0])
    return "POLYGON((" + ", ".join(pts) + "))"


def explain_ms(conn, sql):
    row = conn.execute(text("EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) " + sql)).scalar()
    if isinstance(row, str):
        row = json.loads(row)
    plan = row[0] if isinstance(row, list) else row
    return float(plan["Execution Time"])


def measure(conn, sql, repetitions=REPETITIONS):
    samples = []
    for _ in range(repetitions):
        try:
            samples.append(explain_ms(conn, sql))
        except Exception as exc:
            return {"median_ms": None, "error": str(exc)[:200]}
    return {
        "median_ms": round(statistics.median(samples), 3),
        "min_ms": round(min(samples), 3),
        "max_ms": round(max(samples), 3),
        "sd_ms": round(statistics.stdev(samples), 3) if len(samples) > 1 else 0.0,
    }


def spearman(xs, ys):
    def ranks(vals):
        order = sorted(range(len(vals)), key=lambda i: vals[i])
        out = [0.0] * len(vals)
        i = 0
        while i < len(order):
            j = i
            while j + 1 < len(order) and vals[order[j + 1]] == vals[order[i]]:
                j += 1
            avg = (i + j) / 2.0 + 1.0
            for k in range(i, j + 1):
                out[order[k]] = avg
            i = j + 1
        return out

    if len(xs) < 3:
        return None
    rx, ry = ranks(xs), ranks(ys)
    n = len(xs)
    mx, my = sum(rx) / n, sum(ry) / n
    num = sum((a - mx) * (b - my) for a, b in zip(rx, ry))
    den = math.sqrt(sum((a - mx) ** 2 for a in rx) * sum((b - my) ** 2 for b in ry))
    return round(num / den, 4) if den else None


def main() -> int:
    print("Engine-level cost calibration")
    print("=" * 62)

    with engine.connect() as conn:
        total = conn.execute(text("SELECT COUNT(*) FROM tg_lote")).scalar()
        print(f"dataset: {total} parcels, sector {SECTOR}")
        if not total:
            print("ERROR: dataset is empty, run scripts/seed_data.py first")
            return 1

        # Warm the shared buffers so the first measurement is not an outlier.
        for _ in range(3):
            explain_ms(conn, BUFFER_SQL.format(r=10, q=8, sector=SECTOR))

        buffer_rows = []
        print("\n-- buffer family (r, q) --")
        for r in [10.0, 25.0, 50.0, 75.0, 100.0]:
            for q in [1, 4, 8, 16]:
                m = measure(conn, BUFFER_SQL.format(r=r, q=q, sector=SECTOR))
                score = cost_buffer(r, q)
                buffer_rows.append({"family": "buffer", "r_m": r, "quad_segs": q,
                                    "cost_score": round(score, 1),
                                    "over_tau": score > TAU, **m})
                print(f"   r={r:>5} q={q:>2}  C={score:8.1f} "
                      f"{'OVER' if score > TAU else '    '}  {m['median_ms']:>8} ms")

        polygon_rows = []
        print("\n-- polygon family (V, MBR) --")
        for vertices in [4, 16, 64, 128, 200]:
            for side in [100.0, 300.0, 500.0]:
                mbr = side * side
                if mbr > 250000.0:
                    continue
                wkt = regular_polygon(vertices, side)
                if len(wkt) > 5000:
                    continue
                m = measure(conn, POLYGON_SQL.format(wkt=wkt, sector=SECTOR))
                score = cost_polygon(vertices, mbr)
                polygon_rows.append({"family": "polygon", "vertices": vertices,
                                     "side_m": side, "mbr_area_m2": mbr,
                                     "cost_score": round(score, 1),
                                     "over_tau": score > TAU, **m})
                print(f"   V={vertices:>3} side={side:>5}  C={score:8.1f} "
                      f"{'OVER' if score > TAU else '    '}  {m['median_ms']:>8} ms")

        # The estimator's own scaling claim: cost proportional to (1 + 4q).
        print("\n-- overlay q-scaling at r=50 (predicted ratio vs measured) --")
        overlay_rows = []
        for q in [1, 4, 8, 16]:
            m = measure(conn, OVERLAY_SQL.format(r=50, q=q, sector=SECTOR))
            overlay_rows.append({"family": "overlay", "r_m": 50.0, "quad_segs": q,
                                 "predicted_q_factor": 1 + 4 * q, **m})
            print(f"   q={q:>2}  predicted factor={1 + 4 * q:>3}  {m['median_ms']:>8} ms")

        base = overlay_rows[0]
        for row in overlay_rows:
            if row["median_ms"] and base["median_ms"]:
                row["measured_ratio"] = round(row["median_ms"] / base["median_ms"], 2)
                row["predicted_ratio"] = round(row["predicted_q_factor"] / base["predicted_q_factor"], 2)
                print(f"   q={row['quad_segs']:>2}  measured x{row['measured_ratio']:<5} "
                      f"predicted x{row['predicted_ratio']}")

    rows = buffer_rows + polygon_rows
    ok = [r for r in rows if r.get("median_ms")]
    summary = {
        "tau": TAU,
        "configurations": len(ok),
        "latency_min_ms": min(r["median_ms"] for r in ok) if ok else None,
        "latency_max_ms": max(r["median_ms"] for r in ok) if ok else None,
        "spearman_cost_vs_engine_time": spearman(
            [r["cost_score"] for r in ok], [r["median_ms"] for r in ok]),
        "spearman_buffer_only": spearman(
            [r["cost_score"] for r in buffer_rows if r.get("median_ms")],
            [r["median_ms"] for r in buffer_rows if r.get("median_ms")]),
        "spearman_polygon_only": spearman(
            [r["cost_score"] for r in polygon_rows if r.get("median_ms")],
            [r["median_ms"] for r in polygon_rows if r.get("median_ms")]),
        "over_tau_configurations": sum(1 for r in ok if r["over_tau"]),
        "max_latency_over_tau": max(
            [r["median_ms"] for r in ok if r["over_tau"]], default=None),
        "max_latency_under_tau": max(
            [r["median_ms"] for r in ok if not r["over_tau"]], default=None),
    }

    print()
    print("=" * 62)
    for k, v in summary.items():
        print(f"{k}: {v}")

    os.makedirs("results", exist_ok=True)
    payload = {"summary": summary, "grids": {
        "buffer": buffer_rows, "polygon": polygon_rows, "overlay": overlay_rows}}
    with open("results/cost_calibration.json", "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2)
    print("[OK] Saved results/cost_calibration.json")
    return 0


if __name__ == "__main__":
    sys.exit(main())
