from src.config.database import engine
from sqlalchemy import text

with engine.connect() as conn:
    print("--- SECTORS & ENVELOPE ---")
    rows = conn.execute(text("SELECT cod_sector, count(*), ST_AsText(ST_Envelope(ST_Extent(objcad_lote_gemo))) FROM tg_lote GROUP BY cod_sector ORDER BY cod_sector LIMIT 5;")).fetchall()
    for r in rows:
        print(r)

    print("\n--- OVERLAPS ---")
    c1 = conn.execute(text("SELECT count(*) FROM tg_lote WHERE cod_sector = '0101' AND objcad_lote_gemo && ST_GeomFromText('LINESTRING(270000 8660000, 290000 8680000)', 32718);")).scalar()
    print("Sector 0101 Overlap:", c1)

    c2 = conn.execute(text("SELECT count(*) FROM tg_lote WHERE objcad_lote_gemo && ST_GeomFromText('LINESTRING(270000 8660000, 290000 8680000)', 32718);")).scalar()
    print("Total Overlap:", c2)

    c3 = conn.execute(text("SELECT ST_AsText(ST_Envelope(ST_Extent(objcad_lote_gemo))) FROM tg_lote WHERE cod_sector = '0101';")).scalar()
    print("0101 Envelope:", c3)
