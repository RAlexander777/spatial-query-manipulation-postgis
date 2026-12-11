from fastapi import Depends, HTTPException, Query
from pydantic import BaseModel
from sqlalchemy.orm import Session
from sqlalchemy import text

from src.config.database import get_db
from src.api.spatial_router import build_router
from src.security.spatial_guard import SCIG_FULL

# The six spatial endpoints are shared with every ablation posture; the full SCIG
# policy is the manuscript's Posture C.
router = build_router(
    policy=SCIG_FULL,
    prefix="/mitigated",
    tag="Laboratorio Seguro y Mitigado (SCIG + ORM)",
)


# =====================================================================
# BÚSQUEDA PREDIAL SEGURA (ORM PARAMETRIZADA)
# =====================================================================
@router.get("/predios/buscar")
def buscar_lotes_seguro(
    criterio: str = Query(..., min_length=1, max_length=100),
    db: Session = Depends(get_db)
):
    # Enfoque ORM: Bind parameters automáticos sin concatenación dinámica
    query_sql = """
        SELECT l.id_lote, l.cod_sector, l.tipo_suelo,
               COALESCE(t.nombre_completo, 'Sin Titular') as titular,
               COALESCE(t.autovaluo_soles, 0) as autovaluo,
               ST_AsGeoJSON(ST_Transform(l.objcad_lote_gemo, 4326)) as geojson
        FROM tg_lote l
        LEFT JOIN catastro_titulares t ON l.id_lote = t.id_lote
        WHERE l.id_lote = :crit OR t.nombre_completo = :crit
        LIMIT 50;
    """
    result = db.execute(text(query_sql), {"crit": criterio}).fetchall()
    predios = [
        {
            "id_lote": str(row[0]),
            "cod_sector": str(row[1]) if row[1] else "",
            "tipo_suelo": str(row[2]) if row[2] else "",
            "titular": str(row[3]) if row[3] else "",
            "autovaluo": float(row[4]) if row[4] is not None else 0.0,
            "geojson": row[5]
        }
        for row in result
    ]
    return {
        "status": "success",
        "modo": "mitigated",
        "total": len(predios),
        "predios": predios,
        "query_debug": "SELECT tg_lote ... WHERE l.id_lote = :crit OR t.nombre_completo = :crit [PARAMETRIZADO]"
    }


# =====================================================================
# ENDPOINTS DML / AUTH SEGUROS
# =====================================================================
@router.post("/ficha/modificar")
def modificar_ficha_segura(
    id_lote: str = Query(..., pattern=r"^\d{14}$"),
    nuevo_titular: str = Query(..., min_length=3, max_length=100),
    nuevo_autovaluo: float = Query(..., ge=1.0),
    db: Session = Depends(get_db)
):
    # Mitigado: Validación Pydantic estricta + Parámetros bind
    stmt = text("UPDATE catastro_titulares SET nombre_completo = :titular, autovaluo_soles = :auto WHERE id_lote = :id;")
    db.execute(stmt, {"titular": nuevo_titular, "auto": nuevo_autovaluo, "id": id_lote})
    db.commit()
    return {"status": "success", "message": "Ficha actualizada mediante Bind Parameters ORM."}


@router.delete("/predios/borrar")
def borrar_predios_seguro(
    filtro_sector: str = Query(..., pattern=r"^\d{4}$"),
    db: Session = Depends(get_db)
):
    # Mitigado: Rechaza inyección como 'OR 1=1' mediante regex estricto de 4 dígitos
    stmt = text("DELETE FROM tg_lote WHERE cod_sector = :sec;")
    res = db.execute(stmt, {"sec": filtro_sector})
    db.commit()
    remaining = db.execute(text("SELECT COUNT(*) FROM tg_lote;")).scalar() or 0
    return {"status": "success", "lotes_restantes": remaining, "filas_afectadas": res.rowcount}


@router.post("/auth/login")
def login_seguro(
    username: str = Query(..., pattern=r"^[a-zA-Z0-9_]{3,20}$"),
    password: str = Query(...),
    db: Session = Depends(get_db)
):
    import hashlib
    # Mitigado: Sanitización de caracteres + hash SHA-256 + bind parameter
    stmt = text("SELECT id, username, role FROM catastro_usuarios WHERE username = :u AND password_hash = :p;")
    user = db.execute(stmt, {"u": username, "p": hashlib.sha256(password.encode()).hexdigest()}).first()
    if user:
        return {"status": "success", "usuario": {"id": user[0], "username": user[1], "role": user[2]}}
    raise HTTPException(status_code=401, detail="Credenciales inválidas (Bind seguro).")


class CustomSqlReq(BaseModel):
    query: str


@router.post("/custom-sql")
def custom_sql_seguro(req: CustomSqlReq):
    # Mitigado: Rechaza ejecución de SQL arbitrario en producción
    raise HTTPException(
        status_code=403,
        detail="ACCESO DENEGADO (SCIG Barrier 3): La ejecución de SQL arbitrario en crudo está deshabilitada en el modo Mitigado. Toda consulta debe compilarse vía ORM con tipos estáticos."
    )
