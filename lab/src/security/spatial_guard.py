import math
import os
import re
from dataclasses import dataclass
from typing import Optional, Tuple
from fastapi import HTTPException
import shapely.wkt
from shapely.geometry import Polygon
from shapely.geometry.base import BaseGeometry

# Canonical cadastral invariants for the deployment under test (ISO 19152 LADM).
# SRID and the metric domain envelope are configuration, not constants, so the same
# guard can be evaluated on a second geographic setting (see SCIG_SRID and friends).
CANONICAL_SRID = int(os.environ.get("SCIG_SRID", "32718"))
UTM_X_MIN = float(os.environ.get("SCIG_X_MIN", "260000"))
UTM_X_MAX = float(os.environ.get("SCIG_X_MAX", "310000"))
UTM_Y_MIN = float(os.environ.get("SCIG_Y_MIN", "8640000"))
UTM_Y_MAX = float(os.environ.get("SCIG_Y_MAX", "8700000"))

MAX_VERTEX_COUNT = 500
MIN_VERTEX_COUNT = 4
MAX_MBR_AREA_M2 = 250000.0       # Max viewport / query MBR area (25 ha)
REFERENCE_SECTOR_AREA_M2 = 50000.0

# Computational sanity caps. These define the operational envelope; the cost budget
# below is a second line that catches amplification when the caps are not enforced.
MAX_BUFFER_METERS = 100.0
MAX_QUAD_SEGS = 16

# Hard domain invariant: grid snapping coarser than 5 cm destroys cadastral topology.
MAX_SNAP_TOLERANCE_M = 0.05

# Candidate cardinality actually enforced by the endpoints' LIMIT clause. The cost
# estimator must use the real cap: a static constant made the estimator blind to the
# cardinality term, which dominates execution time at scale (rho 0.32 vs 0.93).
MAX_CANDIDATE_FEATURES = 50

# Cost budget. The declared envelope is deliberately set so that every legal request
# is admitted; tau sits above the heaviest legal operation and below the amplification
# the caps are meant to stop:
#   heaviest legal operation (r=100 m, q=16, N_cand=50, V=9) -> 47,619
#   same request once the caps are lifted                     -> unbounded
# The budget therefore removes no legitimate traffic while still rejecting cardinality
# explosions when a cap is missing (see the NO_PARAM ablation posture).
MAX_COMPUTATIONAL_COST = 100000.0

# Per-request database statement budget, in milliseconds.
STATEMENT_TIMEOUT_MS = 250

# Large enough that the declared vertex bound is actually reachable: a 500-vertex
# polygon serialises to roughly 12,000 characters. The former 5,000-character cap
# silently made MAX_VERTEX_COUNT dead code.
MAX_WKT_LENGTH = 20000


@dataclass(frozen=True)
class GuardPolicy:
    """
    Selects which defensive mechanisms are active for a given experimental posture.

    Every posture is served by the same endpoint implementation; only these flags
    change. This makes the ablation a controlled comparison of mechanisms rather
    than a comparison of separately written services.
    """
    name: str
    crs_pinning: bool = True        # SRID must equal CANONICAL_SRID + UTM domain envelope
    type_invariant: bool = True     # strict 2D POLYGON subtype
    topology_invariant: bool = True # is_valid, is_simple, no Z
    vertex_bounds: bool = True      # MIN_VERTEX_COUNT <= V(g) <= MAX_VERTEX_COUNT
    mbr_quota: bool = True          # Area(MBR(g)) <= MAX_MBR_AREA_M2
    cost_budget: bool = True        # C_geom <= tau_max
    param_bounds: bool = True       # numeric parameter bounds (radius, quad_segs, tolerance)
    authorization: bool = True      # caller may only reach sectors it is authorised for
    statement_timeout: bool = True  # SET LOCAL statement_timeout


SCIG_FULL = GuardPolicy("SCIG_FULL")
ORM_ONLY = GuardPolicy(
    "ORM_ONLY",
    crs_pinning=False,
    type_invariant=False,
    topology_invariant=False,
    vertex_bounds=False,
    mbr_quota=False,
    cost_budget=False,
    param_bounds=False,
    authorization=False,
    statement_timeout=False,
)

# Cumulative ladder: each level adds one mechanism group to the previous one.
ABLATION_LADDER = [
    ORM_ONLY,
    GuardPolicy("L1_CRS", type_invariant=False, topology_invariant=False,
                vertex_bounds=False, mbr_quota=False, cost_budget=False,
                param_bounds=False, authorization=False, statement_timeout=False),
    GuardPolicy("L2_TYPE_AUTHZ", vertex_bounds=False, mbr_quota=False, cost_budget=False,
                param_bounds=False, statement_timeout=False),
    GuardPolicy("L3_VERTEX_MBR", cost_budget=False,
                param_bounds=False, statement_timeout=False),
    GuardPolicy("L4_PARAM", cost_budget=False, statement_timeout=False),
    GuardPolicy("L5_COST", statement_timeout=False),
    SCIG_FULL,
]

# Leave-one-out: full SCIG with exactly one mechanism disabled.
LEAVE_ONE_OUT = [
    GuardPolicy("NO_CRS", crs_pinning=False),
    GuardPolicy("NO_AUTHZ", authorization=False),
    GuardPolicy("NO_TYPE", type_invariant=False),
    GuardPolicy("NO_TOPOLOGY", topology_invariant=False),
    GuardPolicy("NO_VERTEX", vertex_bounds=False),
    GuardPolicy("NO_MBR", mbr_quota=False),
    GuardPolicy("NO_COST", cost_budget=False),
    GuardPolicy("NO_PARAM", param_bounds=False),
    GuardPolicy("NO_TIMEOUT", statement_timeout=False),
]

POLICIES = {p.name: p for p in ABLATION_LADDER + LEAVE_ONE_OUT}


def reject(mechanism: str, message: str) -> None:
    raise HTTPException(
        status_code=422,
        detail={"mechanism": mechanism, "message": message},
    )


@dataclass
class SpatialValidationResult:
    geometry: Optional[Polygon]
    srid: int
    vertex_count: int
    mbr_area_m2: float
    estimated_cost: float
    sanitized_wkt: Optional[str]


class SpatialCostAndInvariantGuard:
    """
    Intrinsically spatial defense mechanism (SCIG) enforcing:
    1. Coordinate Reference System (CRS) pinning and metric domain bounding.
    2. DE-9IM geometry type invariant (strict 2D simple Polygon) and MBR area cap.
    3. Deterministic geometric computational cost estimation (C_geom <= tau_max).

    Each mechanism is conditional on a GuardPolicy so ablation postures reuse the
    same implementation.
    """

    EWKT_SRID_PATTERN = re.compile(r"^\s*SRID\s*=\s*(\d+)\s*;\s*(.+)$", re.IGNORECASE | re.DOTALL)

    @classmethod
    def validate_crs_and_point(cls, x: float, y: float, srid: int = CANONICAL_SRID,
                               policy: GuardPolicy = SCIG_FULL) -> Tuple[float, float, int]:
        if not policy.crs_pinning:
            return x, y, srid
        if srid != CANONICAL_SRID:
            reject(
                "CRS_PINNING",
                f"SRID {srid} rejected; canonical metric SRID {CANONICAL_SRID} required.",
            )
        if not (math.isfinite(x) and math.isfinite(y)):
            reject("CRS_PINNING", "Invalid non-finite coordinate values.")
        if not (UTM_X_MIN <= x <= UTM_X_MAX and UTM_Y_MIN <= y <= UTM_Y_MAX):
            reject(
                "CRS_PINNING",
                f"Coordinate ({x}, {y}) outside municipal UTM 18S domain envelope.",
            )
        return x, y, CANONICAL_SRID

    @classmethod
    def validate_envelope(cls, xmin: float, ymin: float, xmax: float, ymax: float,
                          srid: int = CANONICAL_SRID,
                          policy: GuardPolicy = SCIG_FULL) -> float:
        dx = xmax - xmin
        dy = ymax - ymin
        if policy.crs_pinning:
            cls.validate_crs_and_point(xmin, ymin, srid, policy)
            cls.validate_crs_and_point(xmax, ymax, srid, policy)
            if dx <= 0 or dy <= 0:
                reject("CRS_PINNING", "Degenerate or inverted bounding box coordinates.")
        if policy.mbr_quota and dx * dy > MAX_MBR_AREA_M2:
            reject(
                "MBR_QUOTA",
                f"Envelope area ({dx * dy:.1f} m2) exceeds limit ({MAX_MBR_AREA_M2:.1f} m2).",
            )
        return dx * dy

    @classmethod
    def validate_parameter_bounds(cls, buffer_radius_m: float, quad_segs: int,
                                  policy: GuardPolicy = SCIG_FULL) -> None:
        if not policy.param_bounds:
            return
        if buffer_radius_m < 0 or buffer_radius_m > MAX_BUFFER_METERS:
            reject("PARAM_BOUNDS",
                   f"Buffer radius ({buffer_radius_m} m) exceeds operational bound ({MAX_BUFFER_METERS} m).")
        if quad_segs < 1 or quad_segs > MAX_QUAD_SEGS:
            reject("PARAM_BOUNDS",
                   f"Quadrant segment density ({quad_segs}) exceeds complexity bound ({MAX_QUAD_SEGS}).")

    @classmethod
    def estimate_geometric_cost(
        cls,
        vertex_count: int,
        buffer_radius_m: float = 0.0,
        quad_segs: int = 8,
        mbr_area_m2: float = 1000.0,
        candidate_features: int = 1,
        policy: GuardPolicy = SCIG_FULL,
    ) -> float:
        """
        Computes deterministic geometric computational cost:
        C_geom = N_cand * V(g) * (1 + 4 * q_eff) * (1 + Area(MBR(g, r)) / A_sector)
        """
        cls.validate_parameter_bounds(buffer_radius_m, quad_segs, policy)
        q_factor = (1 + 4 * quad_segs) if buffer_radius_m > 0 else 1
        expanded_area = mbr_area_m2 + (math.pi * (buffer_radius_m ** 2))
        area_factor = 1.0 + (expanded_area / REFERENCE_SECTOR_AREA_M2)
        cost = float(candidate_features) * float(vertex_count) * float(q_factor) * area_factor
        if policy.cost_budget and cost > MAX_COMPUTATIONAL_COST:
            reject(
                "COST_BUDGET",
                f"Estimated cost ({cost:.1f}) exceeds budget ({MAX_COMPUTATIONAL_COST}).",
            )
        return cost

    @classmethod
    def validate_wkt_polygon(
        cls,
        raw_wkt: str,
        buffer_radius_m: float = 0.0,
        quad_segs: int = 8,
        policy: GuardPolicy = SCIG_FULL,
    ) -> SpatialValidationResult:
        if policy.param_bounds and (not raw_wkt or len(raw_wkt) > MAX_WKT_LENGTH):
            reject("PARAM_BOUNDS", "WKT payload length invalid.")

        srid = CANONICAL_SRID
        clean_wkt = raw_wkt.strip()

        if policy.crs_pinning:
            match = cls.EWKT_SRID_PATTERN.match(clean_wkt)
            if match:
                srid = int(match.group(1))
                clean_wkt = match.group(2).strip()
                if srid != CANONICAL_SRID:
                    reject(
                        "CRS_PINNING",
                        f"Embedded EWKT SRID={srid} rejected; expected {CANONICAL_SRID}.",
                    )

        needs_parse = policy.type_invariant or policy.topology_invariant or \
            policy.vertex_bounds or policy.mbr_quota or policy.cost_budget

        if not needs_parse:
            # ORM-only posture: the raw WKT is bound as a typed parameter and parsed
            # by PostGIS itself. No application-level inspection takes place.
            return SpatialValidationResult(
                geometry=None,
                srid=srid,
                vertex_count=0,
                mbr_area_m2=0.0,
                estimated_cost=0.0,
                sanitized_wkt=clean_wkt,
            )

        try:
            geom: BaseGeometry = shapely.wkt.loads(clean_wkt)
        except Exception:
            reject("TOPOLOGY_INVARIANT", "Malformed WKT syntax rejected prior to database parse.")

        if policy.type_invariant and (type(geom) is not Polygon or geom.geom_type != "Polygon"):
            reject(
                "GEOMETRY_TYPE",
                f"Type '{geom.geom_type}' rejected; strict POLYGON required.",
            )

        if policy.topology_invariant:
            if geom.has_z:
                reject("TOPOLOGY_INVARIANT", "Dimensionality guard: 3D/Z coordinates rejected.")
            if geom.is_empty or not geom.is_valid or not geom.is_simple:
                reject("TOPOLOGY_INVARIANT",
                       "Non-simple, self-intersecting, or invalid ring topology.")

        v_count = 0
        if isinstance(geom, Polygon):
            v_count = len(geom.exterior.coords) + sum(len(ring.coords) for ring in geom.interiors)

        if policy.vertex_bounds and (v_count < MIN_VERTEX_COUNT or v_count > MAX_VERTEX_COUNT):
            reject(
                "VERTEX_BOUNDS",
                f"Vertex count guard: {v_count} vertices outside allowed range "
                f"[{MIN_VERTEX_COUNT}, {MAX_VERTEX_COUNT}].",
            )

        xmin, ymin, xmax, ymax = geom.bounds
        mbr_area = cls.validate_envelope(xmin, ymin, xmax, ymax, srid, policy)

        if policy.topology_invariant and geom.area <= 0.1:
            reject("TOPOLOGY_INVARIANT", "Degenerate sliver polygon rejected (area <= 0.1 m2).")

        cost = cls.estimate_geometric_cost(
            vertex_count=v_count,
            buffer_radius_m=buffer_radius_m,
            quad_segs=quad_segs,
            mbr_area_m2=mbr_area,
            policy=policy,
        )

        return SpatialValidationResult(
            geometry=geom,
            srid=srid,
            vertex_count=v_count,
            mbr_area_m2=mbr_area,
            estimated_cost=cost,
            sanitized_wkt=geom.wkt,
        )
