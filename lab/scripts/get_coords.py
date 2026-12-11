from src.config.database import engine
from sqlalchemy import text
import json

with engine.connect() as conn:
    pt = conn.execute(text("SELECT ST_AsGeoJSON(ST_Transform(ST_SetSRID(ST_MakePoint(278957, 8667542), 32718), 4326));")).scalar()
    print('Point 4326:', pt)
    box = conn.execute(text("SELECT ST_AsGeoJSON(ST_Transform(ST_Envelope(ST_GeomFromText('LINESTRING(270000 8660000, 290000 8680000)', 32718)), 4326));")).scalar()
    print('Box 4326:', box)
    line = conn.execute(text("SELECT ST_AsGeoJSON(ST_Transform(ST_GeomFromText('LINESTRING(270000 8660000, 290000 8680000)', 32718), 4326));")).scalar()
    print('Line 4326:', line)
