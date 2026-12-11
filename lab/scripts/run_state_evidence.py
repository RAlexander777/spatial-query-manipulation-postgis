"""
Before-and-after database evidence for the integrity attacks, and disclosure counts
for the read attacks.

Reviewer 2 asked for the observed database changes rather than a successful predicate
evaluation, and Reviewer 4 asked for the security invariant each attack violates and
how the vulnerable code violates it. This script captures, per posture:

  V5, V6  a snapshot of the affected sector before and after the attack: row count,
          total graphic area and a hash of every geometry, plus the per-row diff.
  V1, V2  how many parcels the endpoint returned, and how many of them fall outside
          the caller's authorised sector.

Run with the lab up:
    python lab/scripts/run_state_evidence.py
"""
import argparse
import json
import os
import subprocess
import sys

import requests
from sqlalchemy import text

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from src.config.database import engine
from seed_data import seed_database

API_BASE = os.environ.get("API_BASE", "http://localhost:8020/api/v1")
SECTOR = "0101"
AUTHORISED = {"0101"}          # operador1's scope
PARCEL_ID = "15010100000000"
CX, CY = 278957.0, 8667542.0
SEED_CONTAINER = "catastro_sqli_api"


def seed():
    seed_database(487)


def snapshot():
    with engine.connect() as conn:
        row = conn.execute(text("""
            SELECT count(*) AS n,
                   COALESCE(round(sum(area_grafica)::numeric, 2), 0) AS total_area,
                   COALESCE(md5(string_agg(ST_AsText(objcad_lote_gemo), '|' ORDER BY id_lote)), '') AS geom_hash
            FROM tg_lote
            WHERE cod_sector = :s
        """), {"s": SECTOR}).first()
    return {"rows": int(row[0]), "total_area_m2": float(row[1]), "geom_hash": row[2]}


def per_row_state():
    with engine.connect() as conn:
        rows = conn.execute(text("""
            SELECT id_lote, area_grafica, ST_AsText(objcad_lote_gemo)
            FROM tg_lote WHERE cod_sector = :s ORDER BY id_lote
        """), {"s": SECTOR}).fetchall()
    return {r[0]: (float(r[1]) if r[1] is not None else None, r[2]) for r in rows}


def diff(before, after):
    changed = [k for k in before if k in after and before[k] != after[k]]
    removed = [k for k in before if k not in after]
    return {"rows_changed": len(changed), "rows_removed": len(removed),
            "examples": changed[:3]}


def attack(prefix, case):
    resp = requests.request(case["method"], API_BASE + prefix + case["path"],
                            params=case["params"], timeout=120)
    body = None
    try:
        body = resp.json()
    except Exception:
        pass
    return resp.status_code, body


V5 = {"method": "POST", "path": "/ficha/geometria",
      "params": {"id_lote": PARCEL_ID,
                 "wkt_geom": ("GEOMETRYCOLLECTION(POINT(278957 8667542), "
                              "POLYGON((280000 8668000, 280500 8668000, 280500 8668500, "
                              "280000 8668500, 280000 8668000)))")}}

V6 = {"method": "DELETE", "path": "/predios/depurar-topologia",
      "params": {"tolerancia": 5000.0, "area_minima": 1.0, "cod_sector": SECTOR}}

V1 = {"method": "GET", "path": "/predios/radio",
      "params": {"x": -77.0305, "y": -12.0460, "distancia": 0.5, "srid": 4326,
                 "sector": SECTOR}}

V2 = {"method": "GET", "path": "/predios/bbox",
      "params": {"wkt_geom": "LINESTRING(260000 8640000, 310000 8700000)", "sector": SECTOR}}

# Sector substitution: a well-formed, correctly typed request for a sector the caller
# is not authorised to read. Parameterization cannot stop this; only a scope check can.
V1_SCOPE = {"method": "GET", "path": "/predios/radio",
            "params": {"x": 276989.3, "y": 8670318.8, "distancia": 500.0, "srid": 32718,
                       "sector": "0106"}}


def disclosure(prefix, case):
    """Rows returned, and how many lie outside the caller's authorised scope."""
    status, body = attack(prefix, case)
    total = (body or {}).get("total") if isinstance(body, dict) else None
    out_of_scope = None
    if isinstance(body, dict) and isinstance(body.get("predios"), list):
        sectors = {p.get("cod_sector") for p in body["predios"] if p.get("cod_sector")}
        out_of_scope = len(sectors - AUTHORISED)
    return {"status": status, "rows_returned": total,
            "distinct_sectors_returned": sorted(
                {p.get("cod_sector") for p in (body or {}).get("predios", []) if p.get("cod_sector")}
            ) if isinstance(body, dict) and isinstance(body.get("predios"), list) else None,
            "sectors_outside_scope": out_of_scope}


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", default=os.path.join("lab", "results", "state_evidence.json"))
    args = parser.parse_args()

    report = {}
    for posture, prefix in (("POSTURE_A_DYNAMIC", "/vulnerable"),
                            ("SCIG_FULL", "/mitigated")):
        print(f"[posture] {posture}")
        entry = {}

        # Integrity attacks: before/after database state.
        for name, case in (("V5_TYPE_COERCION", V5), ("V6_GRID_SNAP_COLLAPSE", V6)):
            seed()
            before, rows_before = snapshot(), per_row_state()
            status, body = attack(prefix, case)
            after, rows_after = snapshot(), per_row_state()
            entry[name] = {
                "http_status": status,
                "before": before,
                "after": after,
                "geom_hash_changed": before["geom_hash"] != after["geom_hash"],
                "row_count_delta": after["rows"] - before["rows"],
                "total_area_delta_m2": round(after["total_area_m2"] - before["total_area_m2"], 2),
                **diff(rows_before, rows_after),
            }
            print(f"   {name:<22} HTTP {status}  rows {before['rows']}->{after['rows']}  "
                  f"changed {entry[name]['rows_changed']}  "
                  f"area {entry[name]['total_area_delta_m2']}")

        # Read attacks: disclosure counts against the authorised scope.
        seed()
        for name, case in (("V1_CRS_CONFUSION", V1), ("V2_MBR_POISONING", V2),
                           ("V1_SCOPE_SUBSTITUTION", V1_SCOPE)):
            entry[name] = disclosure(prefix, case)
            print(f"   {name:<22} HTTP {entry[name]['status']}  "
                  f"rows {entry[name]['rows_returned']}  "
                  f"sectors {entry[name]['distinct_sectors_returned']}")

        report[posture] = entry

    seed()
    os.makedirs(os.path.dirname(args.out), exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)
    print(f"[OK] Saved {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
