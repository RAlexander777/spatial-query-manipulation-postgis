"""
Direct measurement of overlay complexity.

Vector 4 of the manuscript is described as quadratic O(V^2) work driven by vertex
amplification through ST_Buffer(quad_segs) followed by ST_Intersection. Reviewer 4
objected that vertex count alone does not determine geometric complexity. This
script measures the actual scaling of GEOS overlay with the number of vertices.

It intersects two regular polygons of V vertices each, for V growing over three
orders of magnitude, and reports execution time together with the fitted log-log
exponent. A quadratic cost would give an exponent near 2.0; a near-linear cost
gives approximately 1.0.

Run inside the API container:
    docker exec catastro_sqli_api python scripts/run_overlay_complexity.py
"""
import json
import math
import os
import statistics
import sys

from sqlalchemy import text

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from src.config.database import engine

REPETITIONS = 7
VERTICES = [100, 500, 1000, 2000, 5000, 10000]
CX, CY = 278957.0, 8667542.0


def polygon(vertices, radius, cx, cy):
    pts = ["%.3f %.3f" % (cx + radius * math.cos(2 * math.pi * i / vertices),
                          cy + radius * math.sin(2 * math.pi * i / vertices))
           for i in range(vertices)]
    pts.append(pts[0])
    return "POLYGON((" + ", ".join(pts) + "))"


def explain_ms(conn, sql):
    row = conn.execute(text("EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) " + sql)).scalar()
    if isinstance(row, str):
        row = json.loads(row)
    plan = row[0] if isinstance(row, list) else row
    return float(plan["Execution Time"])


def fsum(v):
    # Sum both inputs so the planner cannot fold the expression away.
    return v


def main() -> int:
    print("Overlay complexity: ST_Intersection of two V-vertex polygons")
    print("=" * 66)

    rows = []
    with engine.connect() as conn:
        conn.execute(text("SET statement_timeout = '300s';"))
        conn.commit()

        # Warm-up
        for _ in range(3):
            a = polygon(200, 100.0, CX, CY)
            b = polygon(200, 100.0, CX + 50.0, CY + 20.0)
            explain_ms(conn, f"SELECT ST_Area(ST_Intersection(ST_GeomFromText('{a}'), "
                             f"ST_GeomFromText('{b}')))")

        for v in VERTICES:
            a = polygon(v, 100.0, CX, CY)
            b = polygon(v, 100.0, CX + 50.0, CY + 20.0)
            sql = (f"SELECT ST_Area(ST_Intersection(ST_GeomFromText('{a}'), "
                   f"ST_GeomFromText('{b}')))")
            samples = [explain_ms(conn, sql) for _ in range(REPETITIONS)]
            median = statistics.median(samples)
            rows.append({"vertices": v, "median_ms": round(median, 3),
                         "sd_ms": round(statistics.stdev(samples), 3)})
            print(f"   V={v:>6}  {median:>8.3f} ms")

    # Least-squares slope of log(time) vs log(V)
    xs = [math.log(r["vertices"]) for r in rows]
    ys = [math.log(r["median_ms"]) for r in rows]
    n = len(xs)
    mx, my = sum(xs) / n, sum(ys) / n
    den = sum((x - mx) ** 2 for x in xs)
    slope = sum((x - mx) * (y - my) for x, y in zip(xs, ys)) / den if den else None
    intercept = my - slope * mx if slope is not None else None
    ss_res = sum((y - (intercept + slope * x)) ** 2 for x, y in zip(xs, ys))
    ss_tot = sum((y - my) ** 2 for y in ys)
    r2 = 1 - ss_res / ss_tot if ss_tot else None

    first, last = rows[0], rows[-1]
    summary = {
        "vertices_range": [first["vertices"], last["vertices"]],
        "time_ms_first": first["median_ms"],
        "time_ms_last": last["median_ms"],
        "measured_growth": round(last["median_ms"] / first["median_ms"], 2),
        "vertex_growth": round(last["vertices"] / first["vertices"], 2),
        "fitted_exponent": round(slope, 3) if slope is not None else None,
        "fit_r2": round(r2, 4) if r2 is not None else None,
        "quadratic_would_give": 2.0,
    }

    print()
    print("=" * 66)
    for k, v in summary.items():
        print(f"{k}: {v}")

    os.makedirs("results", exist_ok=True)
    with open("results/overlay_complexity.json", "w", encoding="utf-8") as f:
        json.dump({"summary": summary, "rows": rows}, f, indent=2)
    print("[OK] Saved results/overlay_complexity.json")
    return 0


if __name__ == "__main__":
    sys.exit(main())
