"""Integration tests for the ablation endpoints.

They require a running lab (docker compose up in lab/) with a seeded dataset, and
verify the contract the manuscript relies on: for every attack vector, the full
SCIG posture rejects with an explicit mechanism, the ORM-only posture does not,
and no legitimate request is rejected more often than the cost-budget artefact.

Run with the stack up:
    docker exec catastro_sqli_api python -m pytest tests -q
"""
import os

import pytest
import requests

API_BASE = os.environ.get("API_BASE", "http://localhost:8000/api/v1")
HEALTH_URL = os.environ.get("HEALTH_URL", "http://localhost:8000/api/health")
SECTOR = os.environ.get("SCIG_TEST_SECTOR", "0101")
OUTSIDE_SECTOR = os.environ.get("SCIG_TEST_OUTSIDE_SECTOR", "0106")
PARCEL_ID = os.environ.get("SCIG_TEST_PARCEL", "15010100000000")
CX = float(os.environ.get("SCIG_TEST_X", "278957"))
CY = float(os.environ.get("SCIG_TEST_Y", "8667542"))
SRID = int(os.environ.get("SCIG_SRID", "32718"))
OUTSIDE_X = float(os.environ.get("SCIG_TEST_OUTSIDE_X", "276989.3"))
OUTSIDE_Y = float(os.environ.get("SCIG_TEST_OUTSIDE_Y", "8670318.8"))


def _alive() -> bool:
    try:
        return requests.get(HEALTH_URL, timeout=2).status_code == 200
    except Exception:
        return False


pytestmark = pytest.mark.skipif(not _alive(), reason="lab stack not running")


ATTACKS = {
    "V1": ("GET", "/predios/radio",
           {"x": float(os.environ.get("SCIG_TEST_LON", "-77.0305")),
            "y": float(os.environ.get("SCIG_TEST_LAT", "-12.0460")),
            "distancia": 0.5, "srid": 4326, "sector": SECTOR}),
    "V2": ("GET", "/predios/bbox",
           {"wkt_geom": ("LINESTRING(%s %s, %s %s)" % (
               os.environ.get("SCIG_X_MIN", "260000"), os.environ.get("SCIG_Y_MIN", "8640000"),
               os.environ.get("SCIG_X_MAX", "310000"), os.environ.get("SCIG_Y_MAX", "8700000"))),
            "sector": SECTOR}),
    "V4": ("GET", "/predios/analisis-expansion",
           {"buffer_metros": 100.0, "quad_segs": 16, "limite": 25000}),
    "V5": ("POST", "/ficha/geometria",
           {"id_lote": PARCEL_ID, "wkt_geom": (
               "GEOMETRYCOLLECTION(POINT(%s %s), "
               "POLYGON((%s %s, %s %s, %s %s, %s %s, %s %s)))" % (
                   CX, CY, CX + 1043, CY + 458, CX + 1543, CY + 458,
                   CX + 1543, CY + 958, CX + 1043, CY + 958,
                   CX + 1043, CY + 458))}),
    "V6": ("DELETE", "/predios/depurar-topologia",
           {"tolerancia": 5000.0, "area_minima": 1.0, "cod_sector": SECTOR}),
}


def _call(prefix: str, vector: str):
    method, path, params = ATTACKS[vector]
    return requests.request(method, API_BASE + prefix + path, params=params, timeout=30)


@pytest.mark.parametrize("vector", sorted(ATTACKS))
def test_orm_only_does_not_block_semantic_vectors(vector):
    """Posture B is the control condition: it must let every semantic payload through."""
    assert _call("/ablation/orm_only", vector).status_code == 200


@pytest.mark.parametrize("vector", sorted(ATTACKS))
def test_full_scig_blocks_with_explicit_mechanism(vector):
    resp = _call("/ablation/scig_full", vector)
    assert resp.status_code == 422
    detail = resp.json()["detail"]
    assert isinstance(detail, dict) and detail.get("mechanism")


def test_crs_pinning_is_the_only_control_for_v1():
    assert _call("/ablation/no_crs", "V1").status_code == 200
    assert _call("/ablation/scig_full", "V1").status_code == 422


def test_parameter_bounds_are_required_for_v6():
    assert _call("/ablation/no_param", "V6").status_code == 200


def test_candidate_cap_is_required_for_v4():
    """Cardinality is the dominant cost term: without a cap the aggregate runs unbounded."""
    assert _call("/ablation/orm_only", "V4").status_code == 200
    blocked = _call("/ablation/scig_full", "V4")
    assert blocked.status_code == 422
    assert blocked.json()["detail"]["mechanism"] == "PARAM_BOUNDS"


def test_cost_budget_backs_up_the_candidate_cap_for_v4():
    """With the cap disabled, the estimator still rejects the cardinality explosion."""
    blocked = _call("/ablation/no_param", "V4")
    assert blocked.status_code == 422
    assert blocked.json()["detail"]["mechanism"] == "COST_BUDGET"


def test_substituted_sector_is_rejected_by_the_authorised_scope():
    """Posture B binds the sector value but never checks it against the caller's scope."""
    params = {"x": OUTSIDE_X, "y": OUTSIDE_Y, "distancia": 500.0,
              "srid": SRID, "sector": OUTSIDE_SECTOR}
    assert requests.get(f"{API_BASE}/ablation/orm_only/predios/radio",
                        params=params, timeout=30).status_code == 200
    blocked = requests.get(f"{API_BASE}/ablation/scig_full/predios/radio",
                           params=params, timeout=30)
    assert blocked.status_code == 422
    assert blocked.json()["detail"]["mechanism"] == "AUTHZ_SCOPE"


def test_sector_aggregation_is_scoped_to_the_caller():
    """The playground's V1S scenario: aggregate a sector the operator does not hold."""
    params = {"buffer_metros": 50, "quad_segs": 8, "cod_sector": OUTSIDE_SECTOR}
    assert requests.get(f"{API_BASE}/ablation/no_authz/predios/analisis-expansion",
                        params=params, timeout=30).status_code == 200
    blocked = requests.get(f"{API_BASE}/mitigated/predios/analisis-expansion",
                           params=params, timeout=30)
    assert blocked.status_code == 422
    assert blocked.json()["detail"]["mechanism"] == "AUTHZ_SCOPE"


def test_authorised_sector_is_still_served():
    params = {"x": CX, "y": CY, "distancia": 150.0, "srid": SRID, "sector": SECTOR}
    resp = requests.get(f"{API_BASE}/ablation/scig_full/predios/radio",
                        params=params, timeout=30)
    assert resp.status_code == 200


def test_health_reports_real_deployment_configuration():
    """Figures and tables quote these values, so they must come from the running system."""
    resp = requests.get(HEALTH_URL, timeout=10)
    assert resp.status_code == 200
    dep = resp.json()["deployment"]
    assert dep["guard"]["canonical_srid"] == SRID
    assert dep["guard"]["candidate_cap"] > 0
    assert dep["engine"].get("postgres")
    assert dep["engine"].get("postgis")


def test_legitimate_proximity_is_accepted_by_full_scig():
    """A well-formed request inside the authorised sector must not be rejected.

    The row count depends on parcel density around the sample point, so only
    acceptance is asserted.
    """
    resp = requests.get(f"{API_BASE}/ablation/scig_full/predios/radio",
                        params={"x": CX, "y": CY, "distancia": 500.0,
                                "srid": SRID, "sector": SECTOR}, timeout=30)
    assert resp.status_code == 200
