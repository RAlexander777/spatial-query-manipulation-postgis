"""Unit tests for the spatial guard policy machinery.

These run without a database or a running API: they exercise exactly the logic
that decides whether a payload is accepted or rejected, and which mechanism is
reported. Every assertion here corresponds to a claim the manuscript makes.
"""
import math
import os

import pytest
from fastapi import HTTPException

from src.security.spatial_guard import (
    ABLATION_LADDER,
    CANONICAL_SRID,
    LEAVE_ONE_OUT,
    MAX_CANDIDATE_FEATURES,
    MAX_COMPUTATIONAL_COST,
    MAX_MBR_AREA_M2,
    MAX_VERTEX_COUNT,
    ORM_ONLY,
    POLICIES,
    SCIG_FULL,
    SpatialCostAndInvariantGuard,
)

# Coordinates follow the deployment under test, so the same tests are valid on a
# second geographic setting.
CX = float(os.environ.get("SCIG_TEST_X", "278957"))
CY = float(os.environ.get("SCIG_TEST_Y", "8667542"))
ENVELOPE_LINE = ("LINESTRING(%s %s, %s %s)"
                 % (os.environ.get("SCIG_X_MIN", "260000"),
                    os.environ.get("SCIG_Y_MIN", "8640000"),
                    os.environ.get("SCIG_X_MAX", "310000"),
                    os.environ.get("SCIG_Y_MAX", "8700000")))
# Puno reference coordinates: outside the Lima UTM 18S envelope. Kept as a
# regression guard against the dataset contamination that invalidated a prior run.
PUNO_X, PUNO_Y = 389840.8, 8248727.8


def square(side: float, cx: float = CX, cy: float = CY) -> str:
    h = side / 2.0
    return (f"POLYGON(({cx - h} {cy - h}, {cx + h} {cy - h}, "
            f"{cx + h} {cy + h}, {cx - h} {cy + h}, {cx - h} {cy - h}))")


def regular_polygon(vertices: int, side: float, cx: float = CX, cy: float = CY) -> str:
    r = side / 2.0
    pts = [f"{cx + r * math.cos(2 * math.pi * i / vertices):.3f} "
           f"{cy + r * math.sin(2 * math.pi * i / vertices):.3f}"
           for i in range(vertices)]
    pts.append(pts[0])
    return "POLYGON((" + ", ".join(pts) + "))"


def mechanism_of(exc_info) -> str:
    return exc_info.value.detail["mechanism"]


# --------------------------------------------------------------------------
# CRS pinning
# --------------------------------------------------------------------------
def test_crs_pinning_rejects_non_canonical_srid():
    with pytest.raises(HTTPException) as exc:
        SpatialCostAndInvariantGuard.validate_crs_and_point(CX, CY, 4326, SCIG_FULL)
    assert exc.value.status_code == 422
    assert mechanism_of(exc) == "CRS_PINNING"


def test_crs_pinning_rejects_coordinates_outside_lima_envelope():
    with pytest.raises(HTTPException) as exc:
        SpatialCostAndInvariantGuard.validate_crs_and_point(PUNO_X, PUNO_Y, CANONICAL_SRID, SCIG_FULL)
    assert mechanism_of(exc) == "CRS_PINNING"


def test_crs_pinning_accepts_canonical_point():
    x, y, srid = SpatialCostAndInvariantGuard.validate_crs_and_point(CX, CY, CANONICAL_SRID, SCIG_FULL)
    assert (x, y, srid) == (CX, CY, CANONICAL_SRID)


def test_orm_only_does_not_pin_crs():
    """Posture B must preserve the CRS-confusion surface, otherwise the comparison is rigged."""
    x, y, srid = SpatialCostAndInvariantGuard.validate_crs_and_point(-77.0305, -12.0460, 4326, ORM_ONLY)
    assert (x, y, srid) == (-77.0305, -12.0460, 4326)


def test_ewkt_prefix_with_foreign_srid_is_rejected():
    with pytest.raises(HTTPException) as exc:
        SpatialCostAndInvariantGuard.validate_wkt_polygon(f"SRID=4326;{square(100)}", policy=SCIG_FULL)
    assert mechanism_of(exc) == "CRS_PINNING"


# --------------------------------------------------------------------------
# Geometry type and topology invariants
# --------------------------------------------------------------------------
def test_type_invariant_rejects_geometrycollection():
    payload = ("GEOMETRYCOLLECTION(POINT(%s %s), "
               "POLYGON((%s %s, %s %s, %s %s, %s %s, %s %s)))" % (
                   CX, CY, CX + 1043, CY + 458, CX + 1543, CY + 458,
                   CX + 1543, CY + 958, CX + 1043, CY + 958, CX + 1043, CY + 458))
    with pytest.raises(HTTPException) as exc:
        SpatialCostAndInvariantGuard.validate_wkt_polygon(payload, policy=SCIG_FULL)
    assert mechanism_of(exc) == "GEOMETRY_TYPE"


def test_type_invariant_rejects_linestring():
    with pytest.raises(HTTPException) as exc:
        SpatialCostAndInvariantGuard.validate_wkt_polygon(ENVELOPE_LINE, policy=SCIG_FULL)
    assert mechanism_of(exc) == "GEOMETRY_TYPE"


def test_topology_invariant_rejects_bowtie():
    bowtie = ("POLYGON((%s %s, %s %s, %s %s, %s %s, %s %s))" % (
        CX - 57, CY - 42, CX + 43, CY + 58, CX + 43, CY - 42,
        CX - 57, CY + 58, CX - 57, CY - 42))
    with pytest.raises(HTTPException) as exc:
        SpatialCostAndInvariantGuard.validate_wkt_polygon(bowtie, policy=SCIG_FULL)
    assert mechanism_of(exc) == "TOPOLOGY_INVARIANT"


def test_topology_invariant_rejects_malformed_wkt():
    with pytest.raises(HTTPException) as exc:
        SpatialCostAndInvariantGuard.validate_wkt_polygon("POLYGON((1 2, 3 4", policy=SCIG_FULL)
    assert mechanism_of(exc) == "TOPOLOGY_INVARIANT"


# --------------------------------------------------------------------------
# MBR quota and vertex bounds
# --------------------------------------------------------------------------
def test_mbr_quota_accepts_envelope_at_the_limit():
    result = SpatialCostAndInvariantGuard.validate_wkt_polygon(square(500.0), policy=SCIG_FULL)
    assert result.mbr_area_m2 == pytest.approx(MAX_MBR_AREA_M2)


def test_mbr_quota_rejects_envelope_above_the_limit():
    with pytest.raises(HTTPException) as exc:
        SpatialCostAndInvariantGuard.validate_wkt_polygon(square(600.0), policy=SCIG_FULL)
    assert mechanism_of(exc) == "MBR_QUOTA"


def test_vertex_bounds_reject_polygon_above_declared_maximum():
    policy = SCIG_FULL.__class__(
        "VERTEX_ONLY", crs_pinning=False, type_invariant=True, topology_invariant=True,
        vertex_bounds=True, mbr_quota=False, cost_budget=False,
        param_bounds=False, statement_timeout=False)
    with pytest.raises(HTTPException) as exc:
        SpatialCostAndInvariantGuard.validate_wkt_polygon(
            regular_polygon(MAX_VERTEX_COUNT + 50, 100.0), policy=policy)
    assert mechanism_of(exc) == "VERTEX_BOUNDS"


def test_declared_vertex_bound_is_reachable():
    """The WKT length cap must not silently pre-empt the vertex bound."""
    # The WKT ring repeats the first coordinate, so MAX-1 distinct vertices give a
    # closed ring of exactly MAX_VERTEX_COUNT coordinates.
    result = SpatialCostAndInvariantGuard.validate_wkt_polygon(
        regular_polygon(MAX_VERTEX_COUNT - 1, 100.0), policy=SCIG_FULL)
    assert result.vertex_count == MAX_VERTEX_COUNT


# --------------------------------------------------------------------------
# Parameter bounds and cost budget
# --------------------------------------------------------------------------
def test_param_bounds_reject_quadrant_amplification():
    with pytest.raises(HTTPException) as exc:
        SpatialCostAndInvariantGuard.estimate_geometric_cost(
            vertex_count=9, buffer_radius_m=80.0, quad_segs=192, policy=SCIG_FULL)
    assert mechanism_of(exc) == "PARAM_BOUNDS"


def test_param_bounds_reject_oversized_buffer():
    with pytest.raises(HTTPException) as exc:
        SpatialCostAndInvariantGuard.estimate_geometric_cost(
            vertex_count=9, buffer_radius_m=5000.0, quad_segs=8, policy=SCIG_FULL)
    assert mechanism_of(exc) == "PARAM_BOUNDS"


def test_cost_budget_rejects_amplification_once_caps_are_lifted():
    """With the parameter caps off, the budget is the only thing stopping amplification."""
    from src.security.spatial_guard import POLICIES

    with pytest.raises(HTTPException) as exc:
        SpatialCostAndInvariantGuard.estimate_geometric_cost(
            vertex_count=9, buffer_radius_m=500.0, quad_segs=64,
            mbr_area_m2=2500.0, candidate_features=MAX_CANDIDATE_FEATURES,
            policy=POLICIES["NO_PARAM"])
    assert mechanism_of(exc) == "COST_BUDGET"


def test_heaviest_legitimate_cadastral_operation_is_admitted():
    """No false positive on the heaviest legitimate operation in the workload."""
    cost = SpatialCostAndInvariantGuard.estimate_geometric_cost(
        vertex_count=9, buffer_radius_m=100.0, quad_segs=16,
        mbr_area_m2=2500.0, candidate_features=MAX_CANDIDATE_FEATURES,
        policy=SCIG_FULL)
    assert cost < MAX_COMPUTATIONAL_COST


def test_cost_budget_uses_real_candidate_cardinality():
    """A static N_cand made the estimator blind to the dominant term at scale."""
    from src.security.spatial_guard import POLICIES

    policy = POLICIES["NO_COST"]  # keep the budget off so proportionality can be observed
    cheap = SpatialCostAndInvariantGuard.estimate_geometric_cost(
        vertex_count=9, buffer_radius_m=50.0, quad_segs=8,
        mbr_area_m2=2500.0, candidate_features=MAX_CANDIDATE_FEATURES, policy=policy)
    expensive = SpatialCostAndInvariantGuard.estimate_geometric_cost(
        vertex_count=9, buffer_radius_m=50.0, quad_segs=8,
        mbr_area_m2=2500.0, candidate_features=MAX_CANDIDATE_FEATURES * 20, policy=policy)
    assert expensive == pytest.approx(cheap * 20)


def test_cardinality_dominates_the_cost_estimate():
    """Multiplying the candidate count must dominate multiplying the geometric terms."""
    from src.security.spatial_guard import POLICIES

    policy = POLICIES["NO_COST"]
    base = SpatialCostAndInvariantGuard.estimate_geometric_cost(
        vertex_count=9, buffer_radius_m=50.0, quad_segs=8,
        mbr_area_m2=2500.0, candidate_features=50, policy=policy)
    more_candidates = SpatialCostAndInvariantGuard.estimate_geometric_cost(
        vertex_count=9, buffer_radius_m=50.0, quad_segs=8,
        mbr_area_m2=2500.0, candidate_features=5000, policy=policy)
    more_geometry = SpatialCostAndInvariantGuard.estimate_geometric_cost(
        vertex_count=9, buffer_radius_m=50.0, quad_segs=16,
        mbr_area_m2=2500.0, candidate_features=50, policy=policy)
    assert more_candidates / base > 50
    assert more_geometry / base < 10


# --------------------------------------------------------------------------
# ORM-only posture really disables every spatial control
# --------------------------------------------------------------------------
def test_orm_only_binds_payload_without_inspection():
    payload = "GEOMETRYCOLLECTION(POINT(278957 8667542), " + square(500.0) + ")"
    result = SpatialCostAndInvariantGuard.validate_wkt_polygon(payload, policy=ORM_ONLY)
    assert result.sanitized_wkt == payload
    assert result.estimated_cost == 0.0
    assert result.mbr_area_m2 == 0.0


def test_orm_only_does_not_reject_oversized_envelope():
    result = SpatialCostAndInvariantGuard.validate_wkt_polygon(square(2000.0), policy=ORM_ONLY)
    assert result.sanitized_wkt is not None


# --------------------------------------------------------------------------
# Policy structure
# --------------------------------------------------------------------------
def test_full_policy_enables_every_mechanism():
    assert SCIG_FULL.crs_pinning and SCIG_FULL.type_invariant and SCIG_FULL.topology_invariant
    assert SCIG_FULL.vertex_bounds and SCIG_FULL.mbr_quota and SCIG_FULL.cost_budget
    assert SCIG_FULL.param_bounds and SCIG_FULL.authorization and SCIG_FULL.statement_timeout


def test_orm_only_disables_every_mechanism():
    fields = ["crs_pinning", "type_invariant", "topology_invariant", "vertex_bounds",
              "mbr_quota", "cost_budget", "param_bounds", "authorization",
              "statement_timeout"]
    assert not any(getattr(ORM_ONLY, f) for f in fields)


def test_ladder_is_cumulative():
    fields = ["crs_pinning", "type_invariant", "topology_invariant", "vertex_bounds",
              "mbr_quota", "cost_budget", "param_bounds", "authorization",
              "statement_timeout"]
    for previous, current in zip(ABLATION_LADDER, ABLATION_LADDER[1:]):
        for field in fields:
            if getattr(previous, field):
                assert getattr(current, field), f"{current.name} drops {field} from {previous.name}"


def test_leave_one_out_disables_exactly_one_mechanism():
    fields = ["crs_pinning", "type_invariant", "topology_invariant", "vertex_bounds",
              "mbr_quota", "cost_budget", "param_bounds", "authorization",
              "statement_timeout"]
    for policy in LEAVE_ONE_OUT:
        disabled = [f for f in fields if not getattr(policy, f)]
        assert len(disabled) == 1, f"{policy.name} disables {disabled}"


def test_policy_registry_covers_every_posture():
    expected = {p.name for p in ABLATION_LADDER} | {p.name for p in LEAVE_ONE_OUT}
    assert set(POLICIES) == expected
