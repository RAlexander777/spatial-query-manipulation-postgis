import time
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import text
from sqlalchemy.exc import OperationalError

from src.config.database import engine, Base
from src.api.vulnerable import router as vulnerable_router
from src.api.mitigated import router as mitigated_router
from src.api.ablation import ABLATION_ROUTERS
from src.api.admin import router as admin_router
from fastapi.responses import FileResponse
import os

app = FastAPI(
    title="Laboratorio de Investigación: Inyección SQL Espacial en PostGIS",
    description="Entorno experimental para simular ataques espaciales (Bypass, Error-Based, Spatial DoS, Tampering, Borrado) y medir mitigaciones ORM.",
    version="1.0.0"
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

@app.on_event("startup")
def startup_event():
    print("Verificando disponibilidad de PostgreSQL/PostGIS...")
    max_retries = 20
    for i in range(max_retries):
        try:
            with engine.connect() as conn:
                conn.execute(text("CREATE EXTENSION IF NOT EXISTS postgis;"))
                conn.commit()
            print("¡Extensión PostGIS verificada con éxito!")
            break
        except OperationalError:
            print(f"Base de datos no lista aún. Reintentando ({i+1}/{max_retries})...")
            time.sleep(2)
            
    print("Creando tablas del esquema catastral...")
    Base.metadata.create_all(bind=engine)
    print("Tablas verificadas.")

app.include_router(vulnerable_router, prefix="/api/v1")
app.include_router(mitigated_router, prefix="/api/v1")
for _ablation_router in ABLATION_ROUTERS:
    app.include_router(_ablation_router, prefix="/api/v1")
app.include_router(admin_router, prefix="/api/v1")

WEB_INDEX = os.path.join(os.path.dirname(os.path.abspath(__file__)), "web", "index.html")

@app.get("/")
def serve_dashboard():
    return FileResponse(WEB_INDEX)

@app.get("/dashboard")
def serve_dashboard_alias():
    return FileResponse(WEB_INDEX)

@app.get("/api/health")
def health_check():
    """Report the deployment configuration so figures and tables can quote it.

    Engine versions and guard thresholds are read from the running system rather than
    hard-coded in the manuscript or in plotting code.
    """
    from src.security.spatial_guard import (
        CANONICAL_SRID, MAX_CANDIDATE_FEATURES, MAX_COMPUTATIONAL_COST,
        MAX_MBR_AREA_M2, MAX_BUFFER_METERS, MAX_QUAD_SEGS,
        MAX_SNAP_TOLERANCE_M, MAX_VERTEX_COUNT, STATEMENT_TIMEOUT_MS,
    )

    engine_info = {}
    try:
        import re as _re
        with engine.connect() as conn:
            row = conn.execute(text("SELECT version(), postgis_full_version();")).first()
        pg = row[0] if row else ""
        pgis = row[1] if row else ""
        m_pg = _re.search(r"PostgreSQL (\d+\.\d+)", pg or "")
        m_pgis = _re.search(r'POSTGIS="([^"]+)"', pgis or "")
        m_geos = _re.search(r'GEOS="([^"]+)"', pgis or "")
        m_proj = _re.search(r'PROJ="([^"]+)"', pgis or "")
        engine_info = {
            "postgres": m_pg.group(1) if m_pg else None,
            "postgis": (m_pgis.group(1).split()[0] if m_pgis else None),
            "geos": (m_geos.group(1).split()[0] if m_geos else None),
            "proj": m_proj.group(1) if m_proj else None,
        }
    except Exception as exc:
        engine_info = {"error": str(exc)[:120]}

    return {
        "status": "online",
        "experiment": "Evaluación de Vulnerabilidades de Inyección SQL Espacial en PostGIS",
        "deployment": {
            "engine": engine_info,
            "guard": {
                "canonical_srid": CANONICAL_SRID,
                "mbr_quota_m2": MAX_MBR_AREA_M2,
                "buffer_max_m": MAX_BUFFER_METERS,
                "quad_segs_max": MAX_QUAD_SEGS,
                "vertex_max": MAX_VERTEX_COUNT,
                "candidate_cap": MAX_CANDIDATE_FEATURES,
                "cost_budget": MAX_COMPUTATIONAL_COST,
                "snap_tolerance_m": MAX_SNAP_TOLERANCE_M,
                "statement_timeout_ms": STATEMENT_TIMEOUT_MS,
            },
        },
        "endpoints": {
            "vulnerable": "/api/v1/vulnerable",
            "mitigated": "/api/v1/mitigated",
            "ablation": "/api/v1/ablation",
            "admin": "/api/v1/admin",
        },
    }

@app.get("/favicon.ico")
def favicon():
    return {}

@app.get("/.well-known/appspecific/com.chrome.devtools.json")
def chrome_devtools_json():
    return {}
