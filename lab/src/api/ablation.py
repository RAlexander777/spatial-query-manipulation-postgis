"""
Ablation postures.

Each posture exposes the same six spatial endpoints over a distinct path prefix and
enables exactly one set of defensive mechanisms (GuardPolicy). Two families are
provided:

  /ablation/l0_orm_only ... /ablation/scig_full
      Cumulative ladder. Each level adds one mechanism group to the previous one,
      isolating the marginal contribution of CRS pinning, type/topology invariants,
      vertex and MBR bounds, the cost estimator and the statement timeout.

  /ablation/no_crs ... /ablation/no_timeout
      Leave-one-out. Full SCIG with exactly one mechanism disabled, isolating how
      much each mechanism contributes on its own.

The ORM-only posture is the manuscript's Posture B: SQLAlchemy/GeoAlchemy2 bind
variables, with no spatial guard of any kind.
"""
from src.api.spatial_router import build_router
from src.security.spatial_guard import ABLATION_LADDER, LEAVE_ONE_OUT, SCIG_FULL

ABLATION_ROUTERS = []

for policy in ABLATION_LADDER + LEAVE_ONE_OUT:
    ABLATION_ROUTERS.append(
        build_router(
            policy=policy,
            prefix=f"/ablation/{policy.name.lower()}",
            tag=f"Ablation {policy.name}",
        )
    )

ORM_ONLY_ROUTER = ABLATION_ROUTERS[0]
FULL_ROUTER = build_router(
    policy=SCIG_FULL,
    prefix="/ablation/scig_full_ref",
    tag="Ablation SCIG reference",
)
