"""
Single implementation of the six spatial endpoints, parameterized by a GuardPolicy.

Every experimental posture (unprotected ORM, ablation ladder levels, leave-one-out
configurations and full SCIG) is served by this module. The only difference between
postures is which mechanisms the policy enables, which keeps the ablation a
controlled comparison instead of a comparison of separately written services.
"""
from fastapi import APIRouter, Depends, Header, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session
from sqlalchemy import select, func, and_, text
from geoalchemy2 import functions as gfunc
from geoalchemy2.elements import WKTElement

from src.config.database import get_db
from src.models.cadastre import TgLote
from src.security.spatial_guard import (
    SpatialCostAndInvariantGuard,
    GuardPolicy,
    SCIG_FULL,
    CANONICAL_SRID,
    MAX_CANDIDATE_FEATURES,
    MAX_SNAP_TOLERANCE_M,
    MAX_WKT_LENGTH,
    STATEMENT_TIMEOUT_MS,
    reject,
)

MAX_PROXIMITY_RADIUS_M = 500.0
CANDIDATE_LIMIT = int(MAX_CANDIDATE_FEATURES)
SECTOR_PATTERN = r"^\d{4}$"


class PoligonoInput(BaseModel):
    wkt_polygon: str = Field(..., max_length=MAX_WKT_LENGTH)


def _check_radius(distancia: float, policy: GuardPolicy) -> None:
    if policy.param_bounds and not (0.0 < distancia <= MAX_PROXIMITY_RADIUS_M):
        reject("PARAM_BOUNDS",
               f"Proximity radius ({distancia} m) outside operational bound (0, {MAX_PROXIMITY_RADIUS_M}] m.")


def _check_sector(sector, policy: GuardPolicy) -> None:
    """A sector code, when supplied, must be a 4-digit cadastral sector.

    Omitting it is a legitimate municipality-wide request; the candidate cap, not the
    filter, is what bounds the work in that case.
    """
    import re
    if not policy.param_bounds or sector is None:
        return
    if not re.match(SECTOR_PATTERN, sector or ""):
        reject("PARAM_BOUNDS", f"Sector code '{sector}' is not a 4-digit cadastral sector.")


def _authorised_sectors(db: Session, operator: str) -> set:
    """Sectors the authenticated principal may read and write."""
    row = db.execute(
        text("SELECT sectores_autorizados FROM catastro_usuarios "
             "WHERE username = :u AND is_active"),
        {"u": operator},
    ).first()
    if not row or not row[0]:
        reject("AUTHZ_SCOPE", f"Principal '{operator}' has no authorised cadastral sector.")
    return {s.strip() for s in row[0].split(",") if s.strip()}


def _scope(db: Session, operator: str, policy: GuardPolicy):
    """None means the posture does not enforce authorization scope."""
    return _authorised_sectors(db, operator) if policy.authorization else None


def _check_scope(sector: str, scope, policy: GuardPolicy) -> None:
    if scope is not None and sector not in scope:
        reject("AUTHZ_SCOPE",
               f"Sector '{sector}' is outside the caller's authorised scope "
               f"({','.join(sorted(scope))}).")


def _check_parcel_scope(db: Session, id_lote: str, scope, policy: GuardPolicy) -> None:
    if scope is None:
        return
    row = db.execute(text("SELECT cod_sector FROM tg_lote WHERE id_lote = :i"),
                     {"i": id_lote}).first()
    if row is None:
        return
    _check_scope(row[0], scope, policy)


def _query_bbox_or_intersects(wkt: str, srid: int, sector: str, db: Session) -> list:
    geom_element = WKTElement(wkt, srid=srid)
    stmt = (
        select(TgLote.id_lote, TgLote.cod_sector, TgLote.area_grafica, TgLote.tipo_suelo)
        .where(and_(TgLote.cod_sector == sector,
                    gfunc.ST_Intersects(TgLote.objcad_lote_gemo, geom_element)))
        .limit(CANDIDATE_LIMIT)
    )
    return db.execute(stmt).fetchall()


def build_router(policy: GuardPolicy = SCIG_FULL,
                 prefix: str = "/mitigated",
                 tag: str = "Laboratorio Seguro y Mitigado (SCIG + ORM)") -> APIRouter:
    router = APIRouter(prefix=prefix, tags=[tag])

    # -----------------------------------------------------------------
    # VECTOR 1: CRS pinning + metric envelope + proximity query
    # -----------------------------------------------------------------
    @router.get("/predios/radio")
    def buscar_predios_radio_seguro(
        x: float = Query(..., description="Easting / longitude"),
        y: float = Query(..., description="Northing / latitude"),
        distancia: float = Query(..., description="Search distance in the input CRS units"),
        srid: int = Query(CANONICAL_SRID, description="Input SRID"),
        sector: str = Query("0101", description="Cadastral sector"),
        x_operator: str = Header("operador1", alias="X-Operator"),
        db: Session = Depends(get_db),
    ):
        scope = _scope(db, x_operator, policy)
        eff_x, eff_y, eff_srid = SpatialCostAndInvariantGuard.validate_crs_and_point(
            x, y, srid, policy)
        _check_radius(distancia, policy)
        _check_sector(sector, policy)
        _check_scope(sector, scope, policy)
        SpatialCostAndInvariantGuard.estimate_geometric_cost(
            vertex_count=4, buffer_radius_m=0.0, quad_segs=1,
            mbr_area_m2=4.0 * abs(distancia) * abs(distancia),
            candidate_features=MAX_CANDIDATE_FEATURES, policy=policy)

        try:
            punto_origen = gfunc.ST_SetSRID(gfunc.ST_MakePoint(eff_x, eff_y), eff_srid)
            filters = [
                TgLote.cod_sector == sector,
                gfunc.ST_DWithin(TgLote.objcad_lote_gemo, punto_origen, distancia),
            ]
            if scope is not None:
                filters.append(TgLote.cod_sector.in_(sorted(scope)))
            stmt = (
                select(
                    TgLote.id_lote,
                    TgLote.cod_sector,
                    TgLote.area_grafica,
                    TgLote.tipo_suelo,
                    gfunc.ST_AsGeoJSON(gfunc.ST_Transform(TgLote.objcad_lote_gemo, 4326)).label("geojson"),
                )
                .where(and_(*filters))
                .limit(CANDIDATE_LIMIT)
            )
            rows = db.execute(stmt).fetchall()
            return {
                "policy": policy.name,
                "total": len(rows),
                "predios": [
                    {
                        "id_lote": r.id_lote,
                        "cod_sector": r.cod_sector,
                        "area_grafica": float(r.area_grafica) if r.area_grafica else None,
                        "tipo_suelo": r.tipo_suelo,
                        "geojson": r.geojson,
                    }
                    for r in rows
                ],
            }
        except HTTPException:
            raise
        except Exception:
            raise HTTPException(status_code=400, detail={"mechanism": "DB_ERROR",
                                                          "message": "Error processing spatial proximity query."})

    # -----------------------------------------------------------------
    # VECTOR 2: MBR / GiST bounding-box query
    # -----------------------------------------------------------------
    @router.get("/predios/bbox")
    def buscar_predios_bbox_seguro(
        wkt_geom: str = Query(..., description="Viewport WKT"),
        sector: str = Query("0101", description="Cadastral sector"),
        x_operator: str = Header("operador1", alias="X-Operator"),
        db: Session = Depends(get_db),
    ):
        scope = _scope(db, x_operator, policy)
        val = SpatialCostAndInvariantGuard.validate_wkt_polygon(wkt_geom, policy=policy)
        _check_sector(sector, policy)
        _check_scope(sector, scope, policy)
        try:
            rows = _query_bbox_or_intersects(val.sanitized_wkt, val.srid, sector, db)
            return {
                "policy": policy.name,
                "total": len(rows),
                "mbr_area_m2": val.mbr_area_m2,
                "estimated_cost": val.estimated_cost,
                "predios": [{"id_lote": r.id_lote, "cod_sector": r.cod_sector} for r in rows],
            }
        except HTTPException:
            raise
        except Exception:
            raise HTTPException(status_code=400, detail={"mechanism": "DB_ERROR",
                                                          "message": "Error in bounded spatial query."})

    # -----------------------------------------------------------------
    # VECTOR 3: pre-execution WKT inspection / error channel suppression
    # -----------------------------------------------------------------
    @router.get("/predios/poligono")
    def render_predios_poligono_seguro_get(
        wkt_polygon: str = Query(..., max_length=MAX_WKT_LENGTH),
        x_operator: str = Header("operador1", alias="X-Operator"),
        db: Session = Depends(get_db),
    ):
        scope = _scope(db, x_operator, policy)
        val = SpatialCostAndInvariantGuard.validate_wkt_polygon(wkt_polygon, policy=policy)
        try:
            geom_element = WKTElement(val.sanitized_wkt, srid=val.srid)
            query = select(TgLote.id_lote).where(
                gfunc.ST_Intersects(TgLote.objcad_lote_gemo, geom_element))
            if scope is not None:
                query = query.where(TgLote.cod_sector.in_(sorted(scope)))
            results = db.execute(query.limit(20)).scalars().all()
            return {"policy": policy.name, "status": "success",
                    "count": len(results), "rendered_features": results}
        except HTTPException:
            raise
        except Exception:
            raise HTTPException(status_code=400, detail={"mechanism": "DB_ERROR",
                                                          "message": "Spatial intersection processing error."})

    @router.post("/predios/poligono")
    def render_predios_poligono_seguro(
        payload: PoligonoInput,
        x_operator: str = Header("operador1", alias="X-Operator"),
        db: Session = Depends(get_db),
    ):
        scope = _scope(db, x_operator, policy)
        val = SpatialCostAndInvariantGuard.validate_wkt_polygon(payload.wkt_polygon, policy=policy)
        try:
            geom_element = WKTElement(val.sanitized_wkt, srid=val.srid)
            query = select(TgLote.id_lote).where(
                gfunc.ST_Intersects(TgLote.objcad_lote_gemo, geom_element))
            if scope is not None:
                query = query.where(TgLote.cod_sector.in_(sorted(scope)))
            results = db.execute(query.limit(20)).scalars().all()
            return {"policy": policy.name, "status": "success",
                    "count": len(results), "rendered_features": results}
        except HTTPException:
            raise
        except Exception:
            raise HTTPException(status_code=400, detail={"mechanism": "DB_ERROR",
                                                          "message": "Spatial intersection processing error."})

    # -----------------------------------------------------------------
    # VECTOR 4: geometric cost limiter on buffer/overlay amplification
    # -----------------------------------------------------------------
    @router.get("/predios/analisis-expansion")
    def analisis_expansion_seguro(
        buffer_metros: float = Query(..., description="Buffer distance (m)"),
        quad_segs: int = Query(8, description="Quadrant segment density"),
        cod_sector: str = Query(None, description="Optional cadastral sector; omitted means municipality-wide"),
        limite: int = Query(CANDIDATE_LIMIT, description="Candidate parcels aggregated per request"),
        x_operator: str = Header("operador1", alias="X-Operator"),
        db: Session = Depends(get_db),
    ):
        scope = _scope(db, x_operator, policy)
        # Cardinality is the dominant cost term at scale, so it is bounded first and
        # then fed to the estimator as the real candidate count. Omitting the sector
        # does not lift the cap: the cap is what bounds the work, not the filter.
        if policy.param_bounds and not (1 <= limite <= MAX_CANDIDATE_FEATURES):
            reject("PARAM_BOUNDS",
                   f"Candidate count ({limite}) outside operational bound "
                   f"[1, {MAX_CANDIDATE_FEATURES}].")
        cost = SpatialCostAndInvariantGuard.estimate_geometric_cost(
            vertex_count=9, buffer_radius_m=buffer_metros, quad_segs=quad_segs,
            mbr_area_m2=2500.0, candidate_features=limite, policy=policy)
        _check_sector(cod_sector, policy)
        if cod_sector is not None:
            _check_scope(cod_sector, scope, policy)
        try:
            if policy.statement_timeout:
                db.execute(text(f"SET LOCAL statement_timeout = '{STATEMENT_TIMEOUT_MS}ms';"))
            query = select(
                TgLote.id_lote,
                gfunc.ST_Area(gfunc.ST_Buffer(TgLote.objcad_lote_gemo,
                                              buffer_metros, quad_segs)).label("area_expandida"),
            )
            if cod_sector:
                query = query.where(TgLote.cod_sector == cod_sector)
            if scope is not None:
                query = query.where(TgLote.cod_sector.in_(sorted(scope)))
            stmt = query.limit(max(1, limite))
            rows = db.execute(stmt).fetchall()
            return {
                "policy": policy.name,
                "status": "completed",
                "estimated_cost": round(cost, 2),
                "resultados": [
                    {"id_lote": r.id_lote,
                     "area_buffer": float(r.area_expandida) if r.area_expandida else None}
                    for r in rows
                ],
            }
        except HTTPException:
            raise
        except Exception:
            raise HTTPException(status_code=422, detail={
                "mechanism": "STATEMENT_TIMEOUT",
                "message": "Geometric computation aborted by timeout.",
            })

    # -----------------------------------------------------------------
    # VECTOR 5: strict DE-9IM type and simplicity invariant
    # -----------------------------------------------------------------
    @router.post("/ficha/geometria")
    def actualizar_geometria_ficha_segura(
        id_lote: str = Query(...),
        wkt_geom: str = Query(..., max_length=MAX_WKT_LENGTH),
        x_operator: str = Header("operador1", alias="X-Operator"),
        db: Session = Depends(get_db),
    ):
        import re
        scope = _scope(db, x_operator, policy)
        if policy.param_bounds and not re.match(r"^\d{14}$", id_lote):
            reject("PARAM_BOUNDS", f"Parcel identifier '{id_lote}' is not a 14-digit cadastral code.")
        _check_parcel_scope(db, id_lote, scope, policy)
        val = SpatialCostAndInvariantGuard.validate_wkt_polygon(wkt_geom, policy=policy)
        return {
            "policy": policy.name,
            "status": "accepted_mitigated",
            "id_lote": id_lote,
            "vertex_count": val.vertex_count,
            "mbr_area_m2": round(val.mbr_area_m2, 2),
            "estimated_cost": round(val.estimated_cost, 2),
        }

    # -----------------------------------------------------------------
    # VECTOR 6: topological distortion bound on grid snapping
    # -----------------------------------------------------------------
    @router.post("/predios/depurar-topologia")
    @router.delete("/predios/depurar-topologia")
    def depurar_topologia_seguro(
        tolerancia: float = Query(..., description="Grid snap tolerance (m)"),
        area_minima: float = Query(1.0, description="Sliver area threshold (m2)"),
        cod_sector: str = Query("0101"),
        filtro_sector: str = Query(None),
        x_operator: str = Header("operador1", alias="X-Operator"),
        db: Session = Depends(get_db),
    ):
        scope = _scope(db, x_operator, policy)
        target_sec = filtro_sector or cod_sector or "0101"
        _check_scope(target_sec, scope, policy)
        if policy.param_bounds:
            if tolerancia > MAX_SNAP_TOLERANCE_M:
                reject("PARAM_BOUNDS",
                       f"Grid snap tolerance ({tolerancia} m) exceeds topological distortion limit "
                       f"({MAX_SNAP_TOLERANCE_M} m).")
            if not (0.0 < area_minima <= 5.0):
                reject("PARAM_BOUNDS", f"Sliver area threshold ({area_minima} m2) outside bound (0, 5] m2.")
        _check_sector(target_sec, policy)
        stmt = (
            select(func.count(TgLote.id_lote))
            .where(and_(
                TgLote.cod_sector == target_sec,
                gfunc.ST_Area(gfunc.ST_SnapToGrid(TgLote.objcad_lote_gemo, tolerancia)) < area_minima,
            ))
        )
        collapsed_count = db.execute(stmt).scalar()
        return {
            "policy": policy.name,
            "status": "safe_topological_evaluation",
            "sector": target_sec,
            "tolerancia_m": tolerancia,
            "parcels_collapsed_and_purged": collapsed_count,
        }

    return router
