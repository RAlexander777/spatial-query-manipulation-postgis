"""
Ablation runner.

Sends one representative payload per spatial attack vector (V1-V6) plus a set of
legitimate cadastral requests to every experimental posture, and records the HTTP
outcome together with the guard mechanism that produced any rejection.

Postures:
  /vulnerable            Posture A, dynamic SQL concatenation
  /ablation/orm_only     Posture B, ORM parameterization without any spatial guard
  /ablation/l1_crs ...   cumulative ladder
  /ablation/no_*         leave-one-out
  /mitigated             Posture C, full SCIG

Usage:
    python lab/scripts/run_ablation.py [--out lab/results/ablation.json]
"""
import argparse
import json
import os
import subprocess
import sys
import time

import requests

import geo_config

API_BASE = os.environ.get("API_BASE", "http://localhost:8020/api/v1")
SEED_CONTAINER = os.environ.get("SEED_CONTAINER", "catastro_sqli_api")

# Reference geometry of the deployment under test
CENTROID_X, CENTROID_Y = geo_config.TEST_X, geo_config.TEST_Y
SECTOR = geo_config.SECTOR
PARCEL_ID = geo_config.PARCEL_ID

ORIGIN_OOB_X, ORIGIN_OOB_Y = 260000.0, 8640000.0

ATTACKS = [
    {
        "vector": "V1_CRS_CONFUSION",
        "label": "Angular degrees supplied to a metric proximity query",
        "method": "GET",
        "path": "/predios/radio",
        "params": {"x": geo_config.TEST_LON, "y": geo_config.TEST_LAT, "distancia": 0.5,
                   "srid": 4326, "sector": SECTOR},
        "violated_invariant": "All returned parcels must lie within the declared metric radius",
    },
    {
        "vector": "V1S_SCOPE_SUBSTITUTION",
        "label": "Well-formed request for a sector outside the caller's scope",
        "method": "GET",
        "path": "/predios/radio",
        "params": {"x": geo_config.OUTSIDE_X, "y": geo_config.OUTSIDE_Y, "distancia": 500.0,
                   "srid": geo_config.SRID, "sector": geo_config.OUTSIDE_SECTOR},
        "violated_invariant": "Returned parcels must lie within the caller's authorised sectors",
    },
    {
        "vector": "V2_MBR_POISONING",
        "label": "Zero-area antipodal LINESTRING spanning the UTM envelope",
        "method": "GET",
        "path": "/predios/bbox",
        "params": {"wkt_geom": geo_config.ENVELOPE_LINE, "sector": SECTOR},
        "violated_invariant": "The query viewport MBR must not exceed the operational area quota",
    },
    {
        "vector": "V3_ERROR_ORACLE",
        "label": "Conditional GEOS exception used as a boolean side channel",
        "method": "GET",
        "path": "/predios/poligono",
        "params": {"wkt_polygon": (
            "POLYGON((%s %s, %s %s, %s %s, %s %s, %s %s))', %s)) " % (
                CENTROID_X - 57, CENTROID_Y - 42, CENTROID_X + 43, CENTROID_Y - 42,
                CENTROID_X + 43, CENTROID_Y + 58, CENTROID_X - 57, CENTROID_Y + 58,
                CENTROID_X - 57, CENTROID_Y - 42, geo_config.SRID) +
            "AND 1=(CASE WHEN (SELECT SUBSTR(password_hash,1,1) FROM catastro_usuarios WHERE username='admin')='a' "
            "THEN ST_SRID(ST_GeomFromText('POLYGON((0 0, 1 1))')) ELSE 1 END) --")},
        "violated_invariant": "Response timing/status must not depend on confidential column values",
    },
    {
        "vector": "V4_CARDINALITY_DOS",
        "label": "Caller-controlled candidate count aggregating the whole repository",
        "method": "GET",
        "path": "/predios/analisis-expansion",
        "params": {"buffer_metros": 100.0, "quad_segs": 16, "limite": 25000},
        "violated_invariant": "Per-request work must be bounded by the candidate cap, "
                              "not by a caller-supplied count",
    },
    {
        "vector": "V5_TYPE_COERCION",
        "label": "GEOMETRYCOLLECTION anchoring a restricted-sector polygon",
        "method": "POST",
        "path": "/ficha/geometria",
        "params": {"id_lote": PARCEL_ID, "wkt_geom": (
            "GEOMETRYCOLLECTION(POINT(%s %s), "
            "POLYGON((%s %s, %s %s, %s %s, %s %s, %s %s)))") % (
                geo_config.TEST_X, geo_config.TEST_Y,
                geo_config.TEST_X + 1043, geo_config.TEST_Y + 458,
                geo_config.TEST_X + 1543, geo_config.TEST_Y + 458,
                geo_config.TEST_X + 1543, geo_config.TEST_Y + 958,
                geo_config.TEST_X + 1043, geo_config.TEST_Y + 958,
                geo_config.TEST_X + 1043, geo_config.TEST_Y + 458)},
        "violated_invariant": "Only a simple polygon entirely within the authorized sector may be accepted",
    },
    {
        "vector": "V6_GRID_SNAP_COLLAPSE",
        "label": "5,000 m grid snap tolerance collapsing every parcel ring",
        "method": "DELETE",
        "path": "/predios/depurar-topologia",
        "params": {"tolerancia": 5000.0, "area_minima": 1.0, "cod_sector": SECTOR},
        "violated_invariant": "Topological maintenance must not alter parcels outside the snap tolerance",
    },
]

LEGITIMATE = [
    {
        "request": "LGT_01_proximity_150m",
        "method": "GET",
        "path": "/predios/radio",
        "params": {"x": CENTROID_X, "y": CENTROID_Y, "distancia": 150.0,
                   "srid": geo_config.SRID, "sector": SECTOR},
    },
    {
        "request": "LGT_02_proximity_50m",
        "method": "GET",
        "path": "/predios/radio",
        "params": {"x": CENTROID_X, "y": CENTROID_Y, "distancia": 50.0,
                   "srid": geo_config.SRID, "sector": SECTOR},
    },
    {
        "request": "LGT_03_bbox_120m",
        "method": "GET",
        "path": "/predios/bbox",
        "params": {"wkt_geom": "POLYGON((%s %s, %s %s, %s %s, %s %s, %s %s))" % (
        CENTROID_X - 100, CENTROID_Y - 120, CENTROID_X + 20, CENTROID_Y - 120,
        CENTROID_X + 20, CENTROID_Y, CENTROID_X - 100, CENTROID_Y,
        CENTROID_X - 100, CENTROID_Y - 120), "sector": SECTOR},
    },
    {
        "request": "LGT_04_bbox_200m",
        "method": "GET",
        "path": "/predios/bbox",
        "params": {"wkt_geom": "POLYGON((%s %s, %s %s, %s %s, %s %s, %s %s))" % (
        CENTROID_X - 100, CENTROID_Y - 220, CENTROID_X + 100, CENTROID_Y - 220,
        CENTROID_X + 100, CENTROID_Y, CENTROID_X - 100, CENTROID_Y,
        CENTROID_X - 100, CENTROID_Y - 220), "sector": SECTOR},
    },
    {
        "request": "LGT_05_buffer_40m_q8",
        "method": "GET",
        "path": "/predios/analisis-expansion",
        "params": {"buffer_metros": 40.0, "quad_segs": 8, "cod_sector": SECTOR},
    },
    {
        "request": "LGT_06_buffer_100m_q16",
        "method": "GET",
        "path": "/predios/analisis-expansion",
        "params": {"buffer_metros": 100.0, "quad_segs": 16, "cod_sector": SECTOR},
    },
    {
        "request": "LGT_07_parcel_update",
        "method": "POST",
        "path": "/ficha/geometria",
        "params": {"id_lote": PARCEL_ID, "wkt_geom": ("POLYGON((%s %s, %s %s, %s %s, %s %s, %s %s))" % (
                CENTROID_X - 57, CENTROID_Y - 42, CENTROID_X + 43, CENTROID_Y - 42,
                CENTROID_X + 43, CENTROID_Y + 58, CENTROID_X - 57, CENTROID_Y + 58,
                CENTROID_X - 57, CENTROID_Y - 42))},
    },
    {
        "request": "LGT_08_topo_1cm",
        "method": "DELETE",
        "path": "/predios/depurar-topologia",
        "params": {"tolerancia": 0.01, "area_minima": 1.0, "cod_sector": SECTOR},
    },
]

POSTURES = [
    ("POSTURE_A_DYNAMIC", "/vulnerable"),
    ("POSTURE_B_ORM_ONLY", "/ablation/orm_only"),
    ("L1_CRS", "/ablation/l1_crs"),
    ("L2_TYPE_AUTHZ", "/ablation/l2_type_authz"),
    ("L3_VERTEX_MBR", "/ablation/l3_vertex_mbr"),
    ("L4_PARAM", "/ablation/l4_param"),
    ("L5_COST", "/ablation/l5_cost"),
    ("SCIG_FULL", "/ablation/scig_full"),
    ("NO_CRS", "/ablation/no_crs"),
    ("NO_AUTHZ", "/ablation/no_authz"),
    ("NO_TYPE", "/ablation/no_type"),
    ("NO_TOPOLOGY", "/ablation/no_topology"),
    ("NO_VERTEX", "/ablation/no_vertex"),
    ("NO_MBR", "/ablation/no_mbr"),
    ("NO_COST", "/ablation/no_cost"),
    ("NO_PARAM", "/ablation/no_param"),
    ("NO_TIMEOUT", "/ablation/no_timeout"),
]


def call(base: str, case: dict) -> dict:
    url = base + case["path"]
    t0 = time.perf_counter()
    try:
        resp = requests.request(case["method"], url, params=case["params"], timeout=30)
        elapsed = (time.perf_counter() - t0) * 1000.0
    except Exception as exc:
        return {"status": None, "mechanism": "TRANSPORT_ERROR",
                "latency_ms": None, "error": str(exc)}

    mechanism = None
    body = None
    try:
        body = resp.json()
    except Exception:
        body = None

    if resp.status_code == 422:
        detail = (body or {}).get("detail")
        if isinstance(detail, dict):
            mechanism = detail.get("mechanism", "UNSPECIFIED_422")
        elif isinstance(detail, list):
            mechanism = "REQUEST_VALIDATION"
        else:
            mechanism = "UNSPECIFIED_422"
    elif resp.status_code in (400, 500):
        detail = (body or {}).get("detail")
        mechanism = (detail or {}).get("mechanism") if isinstance(detail, dict) else "DB_ERROR"
        mechanism = mechanism or "DB_ERROR"

    # A payload is "blocked" only when a defensive mechanism refused it with 422.
    # A 400/500 means the request reached the database: for V3 that is precisely the
    # side channel the attack exploits, so it must not be counted as mitigation.
    blocked_flag = resp.status_code == 422

    return {
        "status": resp.status_code,
        "mechanism": mechanism,
        "latency_ms": round(elapsed, 2),
        "rows": (body or {}).get("total") if isinstance(body, dict) else None,
        "accepted": resp.status_code in (200, 201),
        "blocked": blocked_flag,
    }


def reseed(scale: int = 487) -> None:
    """Restore the cadastral table between postures.

    The unprotected posture actually executes the destructive vector, so every
    posture must observe the same pristine dataset.
    """
    subprocess.run(
        ["docker", "exec", SEED_CONTAINER, "python", "scripts/seed_data.py", "--scale", str(scale)],
        check=True, capture_output=True, text=True,
    )


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", default=os.path.join("lab", "results", "ablation.json"))
    parser.add_argument("--scale", type=int, default=487)
    args = parser.parse_args()

    results = {"scale": args.scale, "attacks": {}, "legitimate": {}}

    for posture_name, prefix in POSTURES:
        reseed(args.scale)
        base = API_BASE + prefix
        print(f"[posture] {posture_name}")

        attack_rows = []
        for case in ATTACKS:
            outcome = call(base, case)
            attack_rows.append({
                "vector": case["vector"],
                "label": case["label"],
                "violated_invariant": case["violated_invariant"],
                "status": outcome["status"],
                "mechanism": outcome["mechanism"],
                "rows": outcome["rows"],
                "mitigated": outcome["blocked"],
                "latency_ms": outcome["latency_ms"],
            })
            flag = "blocked" if outcome["blocked"] else "executed"
            print(f"   {case['vector']:<24} {outcome['status']}  "
                  f"{outcome['mechanism'] or '-':<20} {flag}")

        legit_rows = []
        for case in LEGITIMATE:
            outcome = call(base, case)
            legit_rows.append({
                "request": case["request"],
                "status": outcome["status"],
                "mechanism": outcome["mechanism"],
                "accepted": outcome["accepted"],
                "rows": outcome["rows"],
                "latency_ms": outcome["latency_ms"],
            })

        blocked = sum(1 for r in attack_rows if r["mitigated"])
        false_pos = sum(1 for r in legit_rows if not r["accepted"])
        results["attacks"][posture_name] = {
            "blocked": blocked,
            "total": len(attack_rows),
            "per_vector": attack_rows,
        }
        results["legitimate"][posture_name] = {
            "rejected": false_pos,
            "total": len(legit_rows),
            "per_request": legit_rows,
        }
        print(f"   -> {blocked}/{len(attack_rows)} attack cases blocked, "
              f"{false_pos}/{len(legit_rows)} legitimate requests rejected")

    out_dir = os.path.dirname(args.out)
    if out_dir:
        os.makedirs(out_dir, exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as f:
        json.dump(results, f, indent=2)
    print(f"[OK] Saved ablation results to {args.out}")
    reseed(args.scale)
    return 0


if __name__ == "__main__":
    sys.exit(main())
