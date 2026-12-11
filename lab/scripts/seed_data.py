import argparse
import json
import os
import sys
import time
import hashlib
from sqlalchemy.orm import Session
from sqlalchemy import text

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from src.config.database import SessionLocal, engine, Base
from src.models.cadastre import TgLote, UsuarioSistema, TitularPredio


def _retry(description, fn, attempts=4, delay=2.0):
    """Run a schema-reset statement, retrying on lock contention.

    The API keeps live connections, so a TRUNCATE or DROP can collide with an open
    transaction. Retrying is preferable to leaving the database in a half-seeded state.
    """
    for attempt in range(1, attempts + 1):
        try:
            fn()
            return
        except Exception as exc:
            if attempt == attempts:
                raise
            print(f"   [{description}] lock contention (attempt {attempt}/{attempts}): "
                  f"{type(exc).__name__}; retrying")
            time.sleep(delay * attempt)


def seed_database(target_parcels: int = 487, target_scale: int = None,
                  dataset: str = "lima", srid: int = None):
    if target_scale is not None:
        target_parcels = target_scale
    deploy_srid = srid or int(os.environ.get("SCIG_SRID", "32718"))
    print(f"Initializing schema and seeding target={target_parcels} real OSM parcels ({dataset}, EPSG:{deploy_srid})...")
    with engine.connect() as conn:
        conn.execute(text("CREATE EXTENSION IF NOT EXISTS postgis;"))
        conn.commit()
    # The geometry column carries a fixed SRID, so a deployment on a different CRS
    # needs the table rebuilt rather than reused.
    with engine.connect() as conn:
        try:
            existing_srid = conn.execute(text(
                "SELECT Find_SRID('public', 'tg_lote', 'objcad_lote_gemo')"
            )).scalar()
        except Exception:
            existing_srid = None
        if existing_srid is not None and int(existing_srid) != deploy_srid:
            print(f"   existing tg_lote is EPSG:{existing_srid}; rebuilding for EPSG:{deploy_srid}")
            conn.execute(text("DROP TABLE IF EXISTS tg_lote CASCADE;"))
            conn.commit()
    Base.metadata.create_all(bind=engine)

    # create_all does not alter existing tables, so the authorization column is added
    # explicitly to keep an already-provisioned volume usable.
    with engine.connect() as conn:
        conn.execute(text(
            "ALTER TABLE catastro_usuarios "
            "ADD COLUMN IF NOT EXISTS sectores_autorizados VARCHAR(100) DEFAULT '0101';"
        ))
        conn.commit()

    db: Session = SessionLocal()

    def _truncate():
        db.execute(text("TRUNCATE TABLE catastro_usuarios, catastro_titulares, tg_lote CASCADE;"))
        db.commit()

    _retry("truncate", _truncate)

    admin_pass = hashlib.sha256("TokenCatastralSecreto2026".encode()).hexdigest()
    user_admin = UsuarioSistema(
        username="admin",
        password_hash=admin_pass,
        role="superadmin_catastro",
        email="admin.catastro@infraestructura.gob.pe",
        sectores_autorizados="0101,0102,0103,0104,0105,0106"
    )
    user_operador = UsuarioSistema(
        username="operador1",
        password_hash=hashlib.sha256("OperadorLima2026".encode()).hexdigest(),
        role="tecnico_gis",
        email="operador1@infraestructura.gob.pe",
        sectores_autorizados="0101"
    )
    db.add_all([user_admin, user_operador])
    db.commit()

    data_dir = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "data")
    files = {"lima": "lima_osm_real.json", "arequipa": "sur_peru_osm_real.json"}
    real_osm_path = os.path.join(data_dir, files[dataset])

    if not os.path.exists(real_osm_path):
        raise FileNotFoundError(f"Real OSM dataset not found at {real_osm_path}. Run ingest_lima.py first.")

    with open(real_osm_path, "r", encoding="utf-8") as f:
        osm_payload = json.load(f)

    all_polygons = osm_payload.get("polygons", [])

    # The dataset carries six real Lima zone labels. Sector codes are derived from
    # those labels and the scale is drawn proportionally from every zone, so that each
    # sector grows with N instead of the queried sector staying fixed while the table
    # grows around it.
    zone_key = "sector" if "sector" in all_polygons[0] else "ciudad"
    zone_names = sorted({rec.get(zone_key, "UNKNOWN") for rec in all_polygons})
    zone_codes = {name: "01%02d" % (i + 1) for i, name in enumerate(zone_names)}
    by_zone = {name: [] for name in zone_names}
    for rec in all_polygons:
        by_zone[rec.get(zone_key, "UNKNOWN")].append(rec)
    for name in zone_names:
        by_zone[name].sort(key=lambda r: int(r["osm_id"]))

    # Quotas are proportional to each zone's real size, so the seeded sample keeps the
    # composition of Lima and every sector grows with N. Equal quotas would exhaust the
    # smallest zone before reaching large scales.
    total_available = len(all_polygons)
    quotas = {}
    raw = {name: target_parcels * len(by_zone[name]) / total_available for name in zone_names}
    quotas = {name: int(raw[name]) for name in zone_names}
    shortfall = target_parcels - sum(quotas.values())
    for name in sorted(zone_names, key=lambda n: raw[n] - int(raw[n]), reverse=True)[:shortfall]:
        quotas[name] += 1

    polygons = []
    for name in zone_names:
        take = min(quotas[name], len(by_zone[name]))
        for rec in by_zone[name][:take]:
            polygons.append({"wkt": rec["wkt"], "cod_sector": zone_codes[name]})

    print(f"Loaded {len(polygons)} parcels from {len(zone_names)} zones of {os.path.basename(real_osm_path)}.")
    for name in zone_names:
        code = zone_codes[name]
        print(f"   {code}  {sum(1 for p in polygons if p['cod_sector'] == code):>6} parcels  {name}")

    db.execute(text("DROP TABLE IF EXISTS _staging_osm_lotes;"))
    db.execute(text("""
        CREATE TEMP TABLE _staging_osm_lotes (
            row_idx INT,
            cod_sector TEXT,
            wkt TEXT
        );
    """))

    batch_size = 2500
    for start in range(0, len(polygons), batch_size):
        chunk = [
            {"idx": idx, "sec": rec["cod_sector"], "wkt": rec["wkt"]}
            for idx, rec in enumerate(polygons[start:start + batch_size], start=start)
        ]
        db.execute(
            text("INSERT INTO _staging_osm_lotes (row_idx, cod_sector, wkt) VALUES (:idx, :sec, :wkt)"),
            chunk
        )
    db.commit()

    db.execute(
        text(f"""
            WITH geom_transformed AS (
                SELECT
                    row_idx,
                    cod_sector,
                    ST_Transform(ST_SetSRID(ST_GeomFromText(wkt), 4326), {deploy_srid}) AS geom
                FROM _staging_osm_lotes
            )
            INSERT INTO tg_lote (id_lote, cod_sector, area_grafica, peri_grafico, tipo_suelo, fech_actua, objcad_lote_gemo)
            SELECT
                '150101' || LPAD(row_idx::text, 8, '0'),
                cod_sector,
                ROUND(ST_Area(geom)::numeric, 2),
                ROUND(ST_Perimeter(geom)::numeric, 2),
                CASE WHEN row_idx % 3 = 0 THEN 'RESIDENCIAL_R3'
                     WHEN row_idx % 3 = 1 THEN 'COMERCIAL_C2'
                     ELSE 'ZONA_PROTEGIDA_ZP'
                END,
                CURRENT_DATE,
                geom
            FROM geom_transformed
            ORDER BY row_idx;
        """)
    )

    db.execute(text("""
        INSERT INTO catastro_titulares (id_lote, dni_titular, nombre_completo, autovaluo_soles)
        SELECT
            id_lote,
            LPAD((70000000 + ROW_NUMBER() OVER (ORDER BY id_lote))::text, 8, '0'),
            'Contribuyente Predial ' || (ROW_NUMBER() OVER (ORDER BY id_lote))::text,
            50000.0 + ((ROW_NUMBER() OVER (ORDER BY id_lote)) * 120.0)
        FROM tg_lote;
    """))

    db.execute(text("CREATE INDEX IF NOT EXISTS idx_lote_geom ON tg_lote USING GIST (objcad_lote_gemo);"))
    db.execute(text("CREATE INDEX IF NOT EXISTS idx_lote_sector ON tg_lote (cod_sector);"))
    db.execute(text("ANALYZE tg_lote;"))
    db.execute(text("ANALYZE catastro_titulares;"))
    db.commit()

    total_actual = db.execute(text("SELECT COUNT(*) FROM tg_lote;")).scalar()
    env = db.execute(text("""
        SELECT round(ST_XMin(ST_Extent(objcad_lote_gemo))), round(ST_XMax(ST_Extent(objcad_lote_gemo))),
               round(ST_YMin(ST_Extent(objcad_lote_gemo))), round(ST_YMax(ST_Extent(objcad_lote_gemo)))
        FROM tg_lote
    """)).first()
    db.close()
    if env and env[0] is not None:
        margin = 5000
        print(f"   dataset extent: x {int(env[0])}..{int(env[1])}  y {int(env[2])}..{int(env[3])}")
        print("   guard envelope for this deployment:")
        print(f"     SCIG_SRID={deploy_srid} SCIG_X_MIN={int(env[0]) - margin} "
              f"SCIG_X_MAX={int(env[1]) + margin} SCIG_Y_MIN={int(env[2]) - margin} "
              f"SCIG_Y_MAX={int(env[3]) + margin}")
    print(f"[OK] Seeded {total_actual} 100% real OpenStreetMap parcels in tg_lote (EPSG:32718) with GiST spatial index.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--scale", type=int, default=487, help="Number of real OSM parcels to seed (e.g., 487, 5000, 25000)")
    parser.add_argument("--dataset", choices=["lima", "arequipa"], default="lima")
    parser.add_argument("--srid", type=int, default=None, help="Target projected CRS")
    args = parser.parse_args()
    seed_database(args.scale, dataset=args.dataset, srid=args.srid)
