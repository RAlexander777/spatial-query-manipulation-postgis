"""
Aggregate-regime cost measurement.

The per-request sweep showed that, with the endpoints' LIMIT clauses in place, no
legal configuration costs more than ~2 ms. The remaining question is whether the
estimator protects anything when the query shape permits unbounded work: an
aggregate over a whole sector or table, which is the realistic shape of a cadastral
analysis endpoint.

For each dataset scale this measures, at engine level (EXPLAIN ANALYZE):
  - the aggregate buffered-area computation over the whole sector (no LIMIT)
  - the same over the whole table
and compares the measured time against the estimator's prediction both with its
hardcoded N_cand = 10 (what the endpoint actually uses) and with the real candidate
cardinality.

Run inside the API container:
    docker exec catastro_sqli_api python scripts/run_cost_aggregate.py
"""
import json
import math
import os
import statistics
import subprocess
import sys

from sqlalchemy import text

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from src.config.database import engine

SECTOR = "0101"
A_SECTOR = 50000.0
REPETITIONS = 3
SCALES = [487, 5000, 25000]
CONFIGS = [(10.0, 1), (50.0, 8), (100.0, 16)]

SECTOR_SQL = (
    "SELECT COALESCE(SUM(ST_Area(ST_Buffer(objcad_lote_gemo, {r}, {q}))), 0) "
    "FROM tg_lote WHERE cod_sector = '{sector}'"
)
TABLE_SQL = "SELECT COALESCE(SUM(ST_Area(ST_Buffer(objcad_lote_gemo, {r}, {q}))), 0) FROM tg_lote"


def cost(r, q, n_cand, v=9, mbr=2500.0):
    q_factor = (1 + 4 * q) if r > 0 else 1
    area_factor = 1.0 + (mbr + math.pi * r * r) / A_SECTOR
    return n_cand * v * q_factor * area_factor


def explain_ms(conn, sql):
    row = conn.execute(text("EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) " + sql)).scalar()
    if isinstance(row, str):
        row = json.loads(row)
    plan = row[0] if isinstance(row, list) else row
    return float(plan["Execution Time"])


def measure(conn, sql, repetitions=REPETITIONS):
    samples = []
    for _ in range(repetitions):
        samples.append(explain_ms(conn, sql))
    return {
        "median_ms": round(statistics.median(samples), 2),
        "min_ms": round(min(samples), 2),
        "max_ms": round(max(samples), 2),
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


def seed(scale):
    subprocess.run(["python", "scripts/seed_data.py", "--scale", str(scale)],
                   check=True, capture_output=True, text=True)


def main() -> int:
    rows = []
    print("Aggregate-regime cost measurement")
    print("=" * 70)

    for scale in SCALES:
        seed(scale)
        with engine.connect() as conn:
            conn.execute(text("SET statement_timeout = '180s';"))
            conn.commit()
            conn.execute(text("ANALYZE tg_lote;"))
            conn.commit()

            total = conn.execute(text("SELECT COUNT(*) FROM tg_lote")).scalar()
            sector_n = conn.execute(
                text("SELECT COUNT(*) FROM tg_lote WHERE cod_sector = :s"), {"s": SECTOR}).scalar()
            print(f"\nN={total}  sector {SECTOR}: {sector_n} parcels")

            for r, q in CONFIGS:
                sec = measure(conn, SECTOR_SQL.format(r=r, q=q, sector=SECTOR))
                tab = measure(conn, TABLE_SQL.format(r=r, q=q))
                row = {
                    "scale": total,
                    "sector_parcels": sector_n,
                    "r_m": r,
                    "quad_segs": q,
                    "sector_ms": sec["median_ms"],
                    "table_ms": tab["median_ms"],
                    "cost_static_ncand": round(cost(r, q, 10), 1),
                    "cost_real_sector": round(cost(r, q, sector_n), 1),
                    "cost_real_table": round(cost(r, q, total), 1),
                }
                rows.append(row)
                print(f"   r={r:>5} q={q:>2}  sector {sec['median_ms']:>9} ms  "
                      f"table {tab['median_ms']:>9} ms  "
                      f"| C(ncand=10)={row['cost_static_ncand']:>9}  "
                      f"C(real table)={row['cost_real_table']:>11}")

    table_rows = [r for r in rows]
    summary = {
        "scales": SCALES,
        "configurations": len(rows),
        "spearman_static_ncand_vs_table_ms": spearman(
            [r["cost_static_ncand"] for r in table_rows], [r["table_ms"] for r in table_rows]),
        "spearman_real_ncand_vs_table_ms": spearman(
            [r["cost_real_table"] for r in table_rows], [r["table_ms"] for r in table_rows]),
        "spearman_real_ncand_vs_sector_ms": spearman(
            [r["cost_real_sector"] for r in table_rows], [r["sector_ms"] for r in table_rows]),
    }

    # Growth with N at a fixed geometry configuration isolates the cardinality term.
    for r, q in CONFIGS:
        series = [x for x in rows if x["r_m"] == r and x["quad_segs"] == q]
        first, last = series[0], series[-1]
        if first["table_ms"]:
            summary[f"growth_N_r{int(r)}_q{q}"] = {
                "table_ms_487": first["table_ms"],
                "table_ms_25000": last["table_ms"],
                "measured_ratio": round(last["table_ms"] / first["table_ms"], 2),
                "table_parcels_ratio": round(last["scale"] / first["scale"], 2),
            }

    print()
    print("=" * 70)
    for k, v in summary.items():
        print(f"{k}: {v}")

    os.makedirs("results", exist_ok=True)
    with open("results/cost_aggregate.json", "w", encoding="utf-8") as f:
        json.dump({"summary": summary, "rows": rows}, f, indent=2)
    print("[OK] Saved results/cost_aggregate.json")
    return 0


if __name__ == "__main__":
    sys.exit(main())
