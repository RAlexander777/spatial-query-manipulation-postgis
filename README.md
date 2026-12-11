# Spatial Query Manipulation in PostGIS Cadastral Systems

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![PostgreSQL 15](https://img.shields.io/badge/PostgreSQL-15.4-336791.svg?logo=postgresql&logoColor=white)](https://www.postgresql.org/)
[![PostGIS 3.3](https://img.shields.io/badge/PostGIS-3.3.4-green.svg)](https://postgis.net/)
[![FastAPI](https://img.shields.io/badge/FastAPI-009688.svg?logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/)
[![ISO 19152 LADM](https://img.shields.io/badge/Standard-ISO%2019152%20LADM-orange.svg)](https://www.iso.org/standard/85621.html)

Experimental artifact for the manuscript:

> **Experimental Evaluation of Spatial Query Manipulation and Denial-of-Service
> Vulnerabilities in PostGIS-Based Cadastral Information Systems**

This repository contains the testbed, the attack and legitimate request corpora, the
Spatial Cost and Invariant Guard (SCIG), the ablation lattice, the measurement harnesses
and every result file reported in the paper. Each number in the manuscript is produced by
a script in `lab/scripts/` and stored as JSON in `lab/results/`; the publication figures are
rendered from those files, never from hardcoded values.

---

## What is here

| Component | Location | Purpose |
|:---|:---|:---|
| Testbed | `lab/` | PostgreSQL 15.4 + PostGIS 3.3.4 + FastAPI, containerized |
| Guard | `lab/src/security/spatial_guard.py` | SCIG policy, nine individually toggleable mechanisms |
| Ablation | `lab/scripts/run_ablation.py` | 17 postures × 7 attack cases, database reseeded between postures |
| Corpora | `lab/payloads/`, `lab/scripts/payloads.py` | 21 development + 31 held-out payloads, 178 legitimate requests |
| Measurements | `lab/scripts/run_*.py` | Latency, throughput, scaling, cardinality, calibration, state evidence |
| Results | `lab/results/*.json` | Every reported figure, one file per experiment |
| Playground | `lab/src/web/index.html` | Browser UI exposing all 17 postures and the operator scope |

---

## Testbed

The two deployments use real OpenStreetMap parcel cartography:

| Deployment | Polygons | Zones | CRS | Engine |
|:---|---:|---:|:---|:---|
| Lima (Peru) | 32,354 | 6 | `EPSG:32718` | PG 15.4 / PostGIS 3.3.4 / GEOS 3.9.0 |
| Arequipa (Peru) | 42,772 | 2 | `EPSG:32719` | PG 15.4 / PostGIS 3.3.4 |
| Lima, second engine | 32,354 | 6 | `EPSG:32718` | PG 16.4 / PostGIS 3.4.3 |

Within each deployment the workload is sampled at three scales, stratified by zone, so the
sector under test grows with the repository instead of staying fixed:

| Scale *N* | Sector parcels |
|---:|---:|
| 487 | 73 |
| 5,000 | 744 |
| 25,000 | 3,721 |

Schema follows ISO 19152 LADM: `tg_lote` (`LA_SpatialUnit`), `catastro_titulares`
(`LA_Party`), `catastro_usuarios` (operators and their authorized sectors).

---

## Attack vectors

Six vectors, plus one variant that isolates the authorization failure.

| # | Vector | Endpoint | Effect measured in the paper |
|:-:|:---|:---|:---|
| V1 | CRS confusion and proximity bypass | `GET /predios/radio` | Returns the whole 73-parcel sector instead of the handful inside the radius |
| **V1S** | Sector substitution (variant of V1) | `GET /predios/analisis-expansion` | Returns parcels from sector `0106` to an operator scoped to `0101` |
| V2 | Bounding-box poisoning of the GiST index | `GET /predios/bbox` | A zero-area linestring drives the index over a 400 km² envelope |
| V3 | Error-channel inference | `GET /predios/poligono` | Syntax-level only: under binding it is refused by the parser, the oracle never fires |
| V4 | Cardinality denial of service | `GET /predios/analisis-expansion` | 41.62 → 233.85 → 1,011.63 ms as the caller-supplied candidate count grows |
| V5 | Type coercion | `POST /ficha/geometria` | Adds 246,403.49 m² of graphic area to one parcel, more than twice the sector total |
| V6 | Grid-snap collapse | `POST /predios/depurar-topologia` | Removes 106,306.85 m² across 73 of 73 rows of a sector |

The central result is negative for parameterization alone: Posture B (ORM binding, no
spatial guard) blocks **0 of 21** development and **0 of 31** held-out payloads, because
each payload is a legal value for the parameter it occupies.

---

## The guard

`GuardPolicy` carries one flag per mechanism, so every posture in the paper is the same
router with a different flag set:

| Mechanism | Bound |
|:---|:---|
| `CRS_PINNING` | Deployment SRID, coordinates inside the deployment envelope |
| `AUTHZ_SCOPE` | `cod_sector` must belong to the caller's authorized sectors |
| `GEOMETRY_TYPE` | Polygon only |
| `TOPOLOGY_INVARIANT` | `is_valid` and `is_simple` |
| `VERTEX_BOUNDS` | ≤ 500 vertices |
| `MBR_QUOTA` | ≤ 25 ha |
| `PARAM_BOUNDS` | Radius ≤ 100 m, `quad_segs` ≤ 16, snap tolerance ≤ 0.05 m, candidate cap = 50 |
| `COST_BUDGET` | `Ĉ_geom` ≤ 100,000 |
| `TIMEOUT` | `statement_timeout` = 250 ms |

The cost estimate is

```
Ĉ_geom = N_cand · V · q · (1 + area(MBR)/A_sector)
```

calibrated at engine level: Spearman 0.93 with the real candidate count against 0.32 with a
static value, vertex exponent 0.23 (R² = 0.79, quadratic refuted), buffer resolution ×13
predicted against ×1.44 measured.

Posture C blocks 52 of 52 attack payloads and rejects 0 of 178 legitimate requests
(Wilson 95% interval 0–2.11%), at a cost of +2.67 ms (+15.6%) over Posture B.

---

## Quick start

Requires Docker Compose v2 and Python 3.11+.

```bash
git clone https://github.com/RAlexander777/spatial-query-manipulation-postgis.git
cd spatial-query-manipulation-postgis/lab

docker compose up -d --build          # PostgreSQL 15.4 + PostGIS 3.3.4 + FastAPI
docker exec catastro_sqli_api python scripts/seed_data.py --scale 487
```

* API: <http://localhost:8020/docs>
* Playground: <http://localhost:8020/>

For the second engine profile (PostgreSQL 16.4 / PostGIS 3.4.3):

```bash
docker compose -f docker-compose.alt.yml up -d --build
```

The playground exposes every posture of the ablation with the operator identity as a
separate control, and reports the HTTP status, the rejection mechanism and the latency of
each request, so a row of the ablation table can be reproduced interactively.

---

## Reproducing the measurements

All harnesses write JSON to `lab/results/` and are safe to re-run.

```bash
docker exec catastro_sqli_api python scripts/run_ablation.py          # 17 postures x 7 cases
docker exec catastro_sqli_api python scripts/run_payload_suite.py     # dev + held-out + legitimate
docker exec catastro_sqli_api python scripts/run_concurrency_curve.py # throughput and percentiles
docker exec catastro_sqli_api python scripts/run_cost_sweep.py        # engine-level calibration
docker exec catastro_sqli_api python scripts/run_cardinality_dos.py   # V4 across three scales
docker exec catastro_sqli_api python scripts/run_state_evidence.py    # before/after database state
```

The second deployment is measured with the same scripts after ingesting the Arequipa
cartography, and the results are mirrored as `*_arequipa.json` and `*_pg16.json`.

The tests verify the contract the paper relies on, and require the stack to be running:

```bash
docker exec catastro_sqli_api python -m pytest tests
```

Figures are rendered from the stored results, never re-measured:

```bash
python run_doctoral_experiments.py --figures-only
```

Figures are written at 600 dpi to `MDPI_JCP_Becerra_Lucano_Submission_v2/figures/`:
`fig1_defense_pipeline.png`, `fig2_concurrency_latency.png`, `fig3_cardinality_dos.png`.

---

## Repository structure

```
.
├── lab/
│   ├── data/                     # OSM cartography: Lima, Arequipa
│   ├── payloads/                 # Development and held-out payload corpora
│   ├── results/                  # One JSON per experiment, source of every figure
│   ├── scripts/                  # Ingestion, seeding, attack and measurement harnesses
│   ├── src/
│   │   ├── api/                  # vulnerable, mitigated, ablation and admin routers
│   │   ├── security/             # SCIG guard and policy
│   │   ├── models/               # SQLAlchemy / GeoAlchemy2 models
│   │   └── web/                  # Bilingual playground
│   ├── tests/                    # Guard unit tests and endpoint integration tests
│   ├── docker-compose.yml        # PostgreSQL 15.4 / PostGIS 3.3.4 profile
│   └── docker-compose.alt.yml    # PostgreSQL 16.4 / PostGIS 3.4.3 profile
├── run_doctoral_experiments.py   # Measurement runner and figure renderer
├── LICENSE
└── README.md
```

---

## Limitations

The cartography is an OpenStreetMap building-footprint proxy, not an official cadastral
dataset. It is geometrically simpler than a production cadastre (68% of the polygons are
single four-cornered rings), so the latency figures are a lower bound for an operational
service, while the security findings depend on request handling and are unaffected. The
application stack is held constant across both deployments; only geography and engine
version vary. Thresholds are constants of this deployment and must be calibrated from the
parcel distribution of another municipality, as described in the manuscript.

---

## Citation

```bibtex
@article{becerra2026spatial_manipulation,
  title   = {Experimental Evaluation of Spatial Query Manipulation and
             Denial-of-Service Vulnerabilities in PostGIS-Based Cadastral
             Information Systems},
  author  = {Becerra-Lucano, Rodrigo Alexander and Ibarra-Cabrera, Manuel J.},
  journal = {Journal of Cybersecurity and Privacy},
  year    = {2026},
  note    = {Manuscript submitted for publication}
}
```

The artifact corresponding to the submitted version is the tagged release
`jcp-submission-v3`.

---

## License

MIT, see [LICENSE](LICENSE). The cartography derives from OpenStreetMap and is available
under the Open Database License.
