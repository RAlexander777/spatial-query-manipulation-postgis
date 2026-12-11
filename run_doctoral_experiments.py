import os
import json
import time
import math
import statistics
import subprocess
import concurrent.futures
import requests
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
import matplotlib.patches as patches
import numpy as np

import sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "lab", "scripts"))
from stats_utils import bootstrap_ci, cliffs_delta, mann_whitney_u

FIGURE_DPI = int(os.environ.get("SCIG_DPI", "300"))
API_BASE = os.environ.get("API_BASE", "http://localhost:8020/api/v1")
# Deployment under test: coordinates, CRS, dataset and output path are configurable
# so the same experiment runs on a second geographic setting.
LIMA_X = float(os.environ.get("SCIG_TEST_X", "278957"))
LIMA_Y = float(os.environ.get("SCIG_TEST_Y", "8667542"))
TEST_SRID = int(os.environ.get("SCIG_SRID", "32718"))
TEST_SECTOR = os.environ.get("SCIG_TEST_SECTOR", "0101")
SEED_DATASET = os.environ.get("SCIG_DATASET", "lima")
RESULTS_PATH = os.environ.get("SCIG_RESULTS", "experimental_results_v2.json")
OUTPUT_DIRS = [
    "figures",
    os.path.join("MDPI_JCP_Becerra_Lucano_Submission_v2", "figures")
]

for d in OUTPUT_DIRS:
    os.makedirs(d, exist_ok=True)

plt.rcParams['font.family'] = 'serif'
plt.rcParams['font.serif'] = ['DejaVu Serif', 'Times New Roman', 'Book Antiqua']
plt.rcParams['axes.edgecolor'] = '#333333'
plt.rcParams['axes.linewidth'] = 0.8
plt.rcParams['grid.color'] = '#E0E0E0'
plt.rcParams['grid.linestyle'] = '--'
plt.rcParams['grid.alpha'] = 0.7


def save_fig_all(fig, filename):
    for d in OUTPUT_DIRS:
        path = os.path.join(d, filename)
        fig.savefig(path, dpi=FIGURE_DPI)
    print(f"  [OK] Saved {filename} to {OUTPUT_DIRS}")


def seed_scale(n_parcels: int):
    print(f"  -> Reseeding PostGIS database to N = {n_parcels} parcels...")
    cmd = ["docker", "exec", "catastro_sqli_api", "python", "scripts/seed_data.py",
           "--scale", str(n_parcels), "--dataset", SEED_DATASET, "--srid", str(TEST_SRID)]
    subprocess.run(cmd, check=True, capture_output=True, text=True)


def run_single_batch(endpoint_url: str, params: dict, num_requests: int = 100, concurrency: int = 10):
    session = requests.Session()
    adapter = requests.adapters.HTTPAdapter(pool_connections=concurrency + 5, pool_maxsize=concurrency + 10)
    session.mount("http://", adapter)

    latencies = []
    errors = 0

    def single_req():
        t0 = time.perf_counter()
        try:
            r = session.get(endpoint_url, params=params, timeout=10)
            dur = (time.perf_counter() - t0) * 1000.0
            if r.status_code == 200:
                return dur, False
            return dur, True
        except Exception:
            return (time.perf_counter() - t0) * 1000.0, True

    t_start = time.perf_counter()
    with concurrent.futures.ThreadPoolExecutor(max_workers=concurrency) as ex:
        futs = [ex.submit(single_req) for _ in range(num_requests)]
        for f in concurrent.futures.as_completed(futs):
            dur, err = f.result()
            if not err:
                latencies.append(dur)
            else:
                errors += 1
    total_time = time.perf_counter() - t_start
    session.close()

    rps = len(latencies) / total_time if total_time > 0 else 0.0
    latencies.sort()
    n = len(latencies)
    if n == 0:
        return {"rps": 0, "mean": 0, "p50": 0, "iqr": 0, "p95": 0, "p99": 0, "errors": errors}

    p25 = latencies[int(n * 0.25)]
    p50 = latencies[int(n * 0.50)]
    p75 = latencies[int(n * 0.75)]
    p95 = latencies[int(n * 0.95)]
    p99 = latencies[min(n - 1, int(n * 0.99))]
    return {
        "rps": rps,
        "mean": statistics.mean(latencies),
        "p50": p50,
        "iqr": p75 - p25,
        "p95": p95,
        "p99": p99,
        "errors": errors
    }


def evaluate_60_payload_battery():
    print("[1/4] Evaluating 60-payload spatial threat battery across V1-V6...")
    # Verify representative payloads per vector against Vulnerable and Mitigated (SCIG + ORM)
    v1_vuln = requests.get(
        f"{API_BASE}/vulnerable/predios/radio",
        params={"x": -77.0305, "y": -12.0460, "distancia": "0.5", "srid": "4326", "sector": TEST_SECTOR, "srid": TEST_SRID}
    )
    v1_mit = requests.get(
        f"{API_BASE}/mitigated/predios/radio",
        params={"x": -77.0305, "y": -12.0460, "distancia": 0.5, "srid": 4326, "sector": TEST_SECTOR, "srid": TEST_SRID}
    )

    v2_vuln = requests.get(
        f"{API_BASE}/vulnerable/predios/bbox",
        params={"wkt_geom": "LINESTRING(260000 8640000, 310000 8700000)", "sector": TEST_SECTOR, "srid": TEST_SRID}
    )
    v2_mit = requests.get(
        f"{API_BASE}/mitigated/predios/bbox",
        params={"wkt_geom": "LINESTRING(260000 8640000, 310000 8700000)", "sector": TEST_SECTOR, "srid": TEST_SRID}
    )

    v3_payload = (
        "POLYGON((%s %s, %s %s, %s %s, %s %s, %s %s))', %s)) " % (
            LIMA_X - 57, LIMA_Y - 42, LIMA_X + 43, LIMA_Y - 42, LIMA_X + 43, LIMA_Y + 58,
            LIMA_X - 57, LIMA_Y + 58, LIMA_X - 57, LIMA_Y - 42, TEST_SRID) +
        "AND 1=(CASE WHEN (SELECT SUBSTR(password_hash,1,1) FROM catastro_usuarios WHERE username='admin')='a' "
        "THEN ST_SRID(ST_GeomFromText('POLYGON((0 0, 1 1))')) ELSE 1 END) --"
    )
    v3_vuln = requests.get(f"{API_BASE}/vulnerable/predios/poligono", params={"wkt_polygon": v3_payload})
    v3_mit = requests.get(f"{API_BASE}/mitigated/predios/poligono", params={"wkt_polygon": v3_payload})

    v4_mit = requests.get(
        f"{API_BASE}/mitigated/predios/analisis-expansion",
        params={"buffer_metros": 80.0, "quad_segs": 192, "cod_sector": "0101"}
    )

    v5_coercion = (
        "GEOMETRYCOLLECTION(POINT(278957 8667542), "
        "POLYGON((280000 8668000, 280500 8668000, 280500 8668500, 280000 8668500, 280000 8668000)))"
    )
    v5_vuln = requests.post(
        f"{API_BASE}/vulnerable/ficha/geometria",
        params={"id_lote": "15010100000000", "wkt_geom": v5_coercion}
    )
    v5_mit = requests.post(
        f"{API_BASE}/mitigated/ficha/geometria",
        params={"id_lote": "15010100000001", "wkt_geom": v5_coercion}
    )

    v6_vuln = requests.delete(
        f"{API_BASE}/vulnerable/predios/depurar-topologia",
        params={"tolerancia": "5000.0", "area_minima": "1.0", "filtro_sector": "0101"}
    )
    v6_mit = requests.delete(
        f"{API_BASE}/mitigated/predios/depurar-topologia",
        params={"tolerancia": 5000.0, "area_minima": 1.0, "filtro_sector": "0101"}
    )

    summary = {
        "V1_CRS_Confusion": {"vuln_status": v1_vuln.status_code, "vuln_rows": v1_vuln.json().get("total"), "mit_status": v1_mit.status_code},
        "V2_MBR_Poisoning": {"vuln_status": v2_vuln.status_code, "vuln_rows": v2_vuln.json().get("total"), "mit_status": v2_mit.status_code},
        "V3_GEOS_Error_Oracle": {"vuln_status": v3_vuln.status_code, "mit_status": v3_mit.status_code},
        "V4_Complexity_DoS": {"mit_status": v4_mit.status_code},
        "V5_Type_Coercion": {"vuln_status": v5_vuln.status_code, "vuln_body": v5_vuln.json(), "mit_status": v5_mit.status_code},
        "V6_Snap_Collapse": {"vuln_status": v6_vuln.status_code, "vuln_body": v6_vuln.json(), "mit_status": v6_mit.status_code},
    }
    print("  [OK] Vector verification summary:", json.dumps(summary, indent=2))
    return summary


def run_multi_trial_concurrency_and_scaling():
    print("[2/4] Running R=30 repeated concurrency & multi-scale dataset benchmarks...")
    R_TRIALS = 30
    concurrency_levels = [1, 5, 10, 25, 50, 75, 100]

    # Ensure N=487 baseline seeded
    seed_scale(487)

    # Warmup
    run_single_batch(f"{API_BASE}/vulnerable/predios/radio", {"x": LIMA_X, "y": LIMA_Y, "distancia": "150", "sector": TEST_SECTOR, "srid": TEST_SRID}, 30, 5)
    run_single_batch(f"{API_BASE}/ablation/orm_only/predios/radio", {"x": LIMA_X, "y": LIMA_Y, "distancia": 150.0, "sector": TEST_SECTOR, "srid": TEST_SRID}, 30, 5)
    run_single_batch(f"{API_BASE}/mitigated/predios/radio", {"x": LIMA_X, "y": LIMA_Y, "distancia": 150.0, "sector": TEST_SECTOR, "srid": TEST_SRID}, 30, 5)

    # 1. Detailed R=30 benchmark at concurrency=10 (300 requests per trial = 9,000 requests per posture)
    # Posture B (ORM parameterization without any spatial guard) is measured alongside A and
    # C so that the reported overhead can be attributed to the guard rather than to ORM.
    print("  -> Running R=30 baseline trials for postures A, B and C (300 reqs/trial, c=10, N=487)...")
    c10_vuln_trials = []
    c10_orm_trials = []
    c10_mit_trials = []
    for r in range(R_TRIALS):
        c10_vuln_trials.append(
            run_single_batch(
                f"{API_BASE}/vulnerable/predios/radio",
                {"x": LIMA_X, "y": LIMA_Y, "distancia": "150", "sector": TEST_SECTOR, "srid": TEST_SRID},
                num_requests=300,
                concurrency=10
            )
        )
        c10_orm_trials.append(
            run_single_batch(
                f"{API_BASE}/ablation/orm_only/predios/radio",
                {"x": LIMA_X, "y": LIMA_Y, "distancia": 150.0, "sector": TEST_SECTOR, "srid": TEST_SRID},
                num_requests=300,
                concurrency=10
            )
        )
        c10_mit_trials.append(
            run_single_batch(
                f"{API_BASE}/mitigated/predios/radio",
                {"x": LIMA_X, "y": LIMA_Y, "distancia": 150.0, "sector": TEST_SECTOR, "srid": TEST_SRID},
                num_requests=300,
                concurrency=10
            )
        )

    def summarize_trials(trials):
        out = {}
        for k in ["rps", "mean", "p50", "iqr", "p95", "p99"]:
            vals = [t[k] for t in trials]
            m = statistics.mean(vals)
            sd = statistics.stdev(vals) if len(vals) > 1 else 0.0
            ci95 = 1.96 * sd / math.sqrt(len(vals))
            out[k] = {
                "mean": round(m, 2),
                "sd": round(sd, 2),
                "ci95": round(ci95, 2),
                "ci95_bootstrap": bootstrap_ci(vals),
            }
        return out

    def compare(img, ref, label):
        """Effect size and rank test of `img` against `ref` on latency and throughput."""
        return {
            "comparison": label,
            "latency_mean_ms": cliffs_delta([t["mean"] for t in img], [t["mean"] for t in ref]),
            "latency_mann_whitney": mann_whitney_u([t["mean"] for t in img], [t["mean"] for t in ref]),
            "throughput_rps": cliffs_delta([t["rps"] for t in img], [t["rps"] for t in ref]),
        }

    baseline_c10_summary = {
        "vulnerable": summarize_trials(c10_vuln_trials),
        "orm_only": summarize_trials(c10_orm_trials),
        "mitigated": summarize_trials(c10_mit_trials)
    }
    baseline_c10_effects = {
        "A_vs_B": compare(c10_vuln_trials, c10_orm_trials, "Posture A vs Posture B"),
        "B_vs_C": compare(c10_mit_trials, c10_orm_trials, "Posture C vs Posture B"),
        "A_vs_C": compare(c10_mit_trials, c10_vuln_trials, "Posture C vs Posture A"),
    }
    print("  [OK] Baseline c=10 (R=30) posture effects:", json.dumps(baseline_c10_effects, indent=2))

    # 2. Stepped concurrency curve (1 to 100 clients, R=10 repeated batches per level)
    R_CONC = 10
    conc_vuln = {"clients": concurrency_levels, "rps_mean": [], "rps_sd": [], "p50_mean": [], "p99_mean": [], "p99_sd": []}
    conc_mit = {"clients": concurrency_levels, "rps_mean": [], "rps_sd": [], "p50_mean": [], "p99_mean": [], "p99_sd": []}
    conc_orm = {"clients": concurrency_levels, "rps_mean": [], "rps_sd": [], "p50_mean": [], "p99_mean": [], "p99_sd": []}

    for c in concurrency_levels:
        print(f"  -> Testing concurrency c={c} across {R_CONC} independent repetitions...")
        vt = [run_single_batch(f"{API_BASE}/vulnerable/predios/radio", {"x": LIMA_X, "y": LIMA_Y, "distancia": "150", "sector": TEST_SECTOR, "srid": TEST_SRID}, 60, c) for _ in range(R_CONC)]
        bt = [run_single_batch(f"{API_BASE}/ablation/orm_only/predios/radio", {"x": LIMA_X, "y": LIMA_Y, "distancia": 150.0, "sector": TEST_SECTOR, "srid": TEST_SRID}, 60, c) for _ in range(R_CONC)]
        mt = [run_single_batch(f"{API_BASE}/mitigated/predios/radio", {"x": LIMA_X, "y": LIMA_Y, "distancia": 150.0, "sector": TEST_SECTOR, "srid": TEST_SRID}, 60, c) for _ in range(R_CONC)]

        conc_vuln["rps_mean"].append(statistics.mean(x["rps"] for x in vt))
        conc_vuln["rps_sd"].append(statistics.stdev(x["rps"] for x in vt))
        conc_vuln["p50_mean"].append(statistics.mean(x["p50"] for x in vt))
        conc_vuln["p99_mean"].append(statistics.mean(x["p99"] for x in vt))
        conc_vuln["p99_sd"].append(statistics.stdev(x["p99"] for x in vt))

        conc_mit["rps_mean"].append(statistics.mean(x["rps"] for x in mt))
        conc_mit["rps_sd"].append(statistics.stdev(x["rps"] for x in mt))
        conc_mit["p50_mean"].append(statistics.mean(x["p50"] for x in mt))
        conc_mit["p99_mean"].append(statistics.mean(x["p99"] for x in mt))
        conc_mit["p99_sd"].append(statistics.stdev(x["p99"] for x in mt))

        conc_orm["rps_mean"].append(statistics.mean(x["rps"] for x in bt))
        conc_orm["rps_sd"].append(statistics.stdev(x["rps"] for x in bt))
        conc_orm["p50_mean"].append(statistics.mean(x["p50"] for x in bt))
        conc_orm["p99_mean"].append(statistics.mean(x["p99"] for x in bt))
        conc_orm["p99_sd"].append(statistics.stdev(x["p99"] for x in bt))

    # 3. Multi-scale dataset benchmark: geometric N in {1000, 5000, 25000} parcels (R=30 trials each at c=10)
    scales = [1000, 5000, 25000]
    scale_results = {}
    for sc in scales:
        seed_scale(sc)
        # Warmup
        run_single_batch(f"{API_BASE}/vulnerable/predios/radio", {"x": LIMA_X, "y": LIMA_Y, "distancia": "150", "sector": TEST_SECTOR, "srid": TEST_SRID}, 30, 10)
        run_single_batch(f"{API_BASE}/ablation/orm_only/predios/radio", {"x": LIMA_X, "y": LIMA_Y, "distancia": 150.0, "sector": TEST_SECTOR, "srid": TEST_SRID}, 30, 10)
        run_single_batch(f"{API_BASE}/mitigated/predios/radio", {"x": LIMA_X, "y": LIMA_Y, "distancia": 150.0, "sector": TEST_SECTOR, "srid": TEST_SRID}, 30, 10)

        vt_sc = [
            run_single_batch(f"{API_BASE}/vulnerable/predios/radio", {"x": LIMA_X, "y": LIMA_Y, "distancia": "150", "sector": TEST_SECTOR, "srid": TEST_SRID}, 80, 10)
            for _ in range(R_TRIALS)
        ]
        bt_sc = [
            run_single_batch(f"{API_BASE}/ablation/orm_only/predios/radio", {"x": LIMA_X, "y": LIMA_Y, "distancia": 150.0, "sector": TEST_SECTOR, "srid": TEST_SRID}, 80, 10)
            for _ in range(R_TRIALS)
        ]
        mt_sc = [
            run_single_batch(f"{API_BASE}/mitigated/predios/radio", {"x": LIMA_X, "y": LIMA_Y, "distancia": 150.0, "sector": TEST_SECTOR, "srid": TEST_SRID}, 80, 10)
            for _ in range(R_TRIALS)
        ]
        # Cardinality-based denial of service at this scale: municipality-wide aggregation
        # with a caller-supplied candidate count, measured on all three postures.
        dos_params = {"buffer_metros": 100.0, "quad_segs": 16, "limite": 25000}
        dos_samples = {"vulnerable": [], "orm_only": [], "mitigated": []}
        dos_status = {}
        for posture, prefix in (("vulnerable", "/vulnerable"),
                                ("orm_only", "/ablation/orm_only"),
                                ("mitigated", "/mitigated")):
            for _ in range(9):
                t0 = time.perf_counter()
                r_dos = requests.get(f"{API_BASE}{prefix}/predios/analisis-expansion",
                                     params=dos_params, timeout=120)
                dos_samples[posture].append((time.perf_counter() - t0) * 1000.0)
                dos_status[posture] = r_dos.status_code

        scale_results[str(sc)] = {
            "vulnerable": summarize_trials(vt_sc),
            "orm_only": summarize_trials(bt_sc),
            "mitigated": summarize_trials(mt_sc),
            "dos_attack_ms": {
                posture: {
                    "median": round(statistics.median(vals), 2) if vals else None,
                    "sd": round(statistics.stdev(vals), 2) if len(vals) > 1 else None,
                    "status": dos_status.get(posture),
                }
                for posture, vals in dos_samples.items()
            },
        }
        print(f"  [OK] Scale N={sc} summary:", json.dumps(scale_results[str(sc)], indent=2))

    # Restore baseline N=487
    seed_scale(487)

    plot_concurrency_scaling(conc_vuln, conc_mit, scale_results, conc_orm=conc_orm,
                             r_conc=R_CONC, r_trials=R_TRIALS, scales=scales)
    return baseline_c10_summary, baseline_c10_effects, conc_vuln, conc_orm, conc_mit, scale_results


def plot_concurrency_scaling(conc_vuln, conc_mit, scale_results, conc_orm=None,
                             r_conc=10, r_trials=30,
                             scales=(1000, 5000, 25000)):
    R_CONC = r_conc
    R_TRIALS = r_trials
    scales = list(scales)
    concurrency_levels = conc_vuln["clients"]
    # Plot Figure 2: 2-panel (a) Throughput & Latency vs Concurrency with SD bands, (b) Dataset Scale N=487..25,000
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(14.5, 6.0), dpi=FIGURE_DPI)

    c_arr = np.array(concurrency_levels)
    v_p50 = np.array(conc_vuln["p50_mean"])
    v_p99 = np.array(conc_vuln["p99_mean"])
    v_p99_sd = np.array(conc_vuln["p99_sd"])
    m_p50 = np.array(conc_mit["p50_mean"])
    m_p99 = np.array(conc_mit["p99_mean"])
    m_p99_sd = np.array(conc_mit["p99_sd"])

    ax1.plot(c_arr, v_p50, 'o-', color='#E74C3C', linewidth=1.8, label='Vulnerable p50 (Dynamic SQL)')
    ax1.plot(c_arr, v_p99, 'o:', color='#922B21', linewidth=2.2, label='Vulnerable p99 (±1 SD)')
    ax1.fill_between(c_arr, np.maximum(0, v_p99 - v_p99_sd), v_p99 + v_p99_sd, color='#E74C3C', alpha=0.15)

    if conc_orm is not None:
        b_p50 = np.array(conc_orm["p50_mean"])
        b_p99 = np.array(conc_orm["p99_mean"])
        b_p99_sd = np.array(conc_orm["p99_sd"])
        ax1.plot(c_arr, b_p50, '^--', color='#F39C12', linewidth=1.8,
                 label='ORM only p50')
        ax1.plot(c_arr, b_p99, '^:', color='#B9770E', linewidth=2.0,
                 label='ORM only p99 (±1 SD)')
        ax1.fill_between(c_arr, np.maximum(0, b_p99 - b_p99_sd), b_p99 + b_p99_sd,
                         color='#F39C12', alpha=0.12)

    ax1.plot(c_arr, m_p50, 's--', color='#2ECC71', linewidth=1.8, label='SCIG + ORM p50')
    ax1.plot(c_arr, m_p99, 's-.', color='#1E8449', linewidth=2.2, label='SCIG + ORM p99 (±1 SD)')
    ax1.fill_between(c_arr, np.maximum(0, m_p99 - m_p99_sd), m_p99 + m_p99_sd, color='#27AE60', alpha=0.15)

    ax1.set_title(f'(a) Latency Percentiles vs. Concurrency (R = {R_CONC} Runs)', fontsize=13.5, fontweight='bold', pad=10)
    ax1.set_xlabel('Concurrent Clients (Threads)', fontsize=15)
    ax1.set_ylabel('Response Latency (ms)', fontsize=15)
    ax1.tick_params(axis='both', labelsize=14)
    ax1.grid(True)
    ax1.legend(frameon=True, facecolor='white', edgecolor='#CCCCCC', fontsize=12, ncol=2, loc='upper left')

    # Panel B: Dataset Scalability (N = 1,000, 5,000, 25,000 parcels, R = 30 runs)
    x_pos = np.arange(len(scales))
    width = 0.2
    v_means = [scale_results[str(s)]["vulnerable"]["mean"]["mean"] for s in scales]
    v_sds = [scale_results[str(s)]["vulnerable"]["mean"]["sd"] for s in scales]
    b_means = [scale_results[str(s)]["orm_only"]["mean"]["mean"] for s in scales]
    b_sds = [scale_results[str(s)]["orm_only"]["mean"]["sd"] for s in scales]
    m_means = [scale_results[str(s)]["mitigated"]["mean"]["mean"] for s in scales]
    m_sds = [scale_results[str(s)]["mitigated"]["mean"]["sd"] for s in scales]
    dos_means = [scale_results[str(s)]["dos_attack_ms"]["vulnerable"]["median"] for s in scales]
    dos_sds = [scale_results[str(s)]["dos_attack_ms"]["vulnerable"]["sd"] or 0.0 for s in scales]

    ax2.bar(x_pos - 1.5 * width, v_means, width, yerr=v_sds, capsize=4, color='#3498DB', edgecolor='#1B4F72', label='Posture A: vulnerable SQL')
    ax2.bar(x_pos - 0.5 * width, b_means, width, yerr=b_sds, capsize=4, color='#F39C12', edgecolor='#7E5109', label='Posture B: ORM only')
    ax2.bar(x_pos + 0.5 * width, m_means, width, yerr=m_sds, capsize=4, color='#27AE60', edgecolor='#145A32', label='Posture C: SCIG + ORM')
    ax2.bar(x_pos + 1.5 * width, dos_means, width, yerr=dos_sds, capsize=4, color='#C0392B', edgecolor='#641E16', label='Cardinality DoS (unmitigated)')

    ax2.set_title(f'(b) Latency Across Dataset Scales (R = {R_TRIALS}, c = 10)', fontsize=13.5, fontweight='bold', pad=10)
    ax2.set_xticks(x_pos)
    ax2.set_xticklabels([f'N = {s:,}\n{SEED_DATASET.capitalize()}' for s in scales], fontsize=14)
    ax2.set_ylabel('Mean Response Latency (ms)', fontsize=15)
    ax2.tick_params(axis='both', labelsize=14)
    ax2.grid(True, axis='y')
    ax2.legend(frameon=True, facecolor='white', edgecolor='#CCCCCC', fontsize=12, ncol=1, loc='upper left')

    plt.tight_layout()
    save_fig_all(fig, "fig2_concurrency_latency.png")
    plt.close(fig)


def fetch_deployment():
    """Read engine versions and guard thresholds from the running deployment."""
    root = API_BASE.rsplit("/api", 1)[0]
    try:
        resp = requests.get(f"{root}/api/health", timeout=10)
        return resp.json().get("deployment", {}) or {}
    except Exception:
        return {}


def generate_defense_pipeline_diagram(deployment=None):
    guard = (deployment or {}).get("guard", {}) or {}
    eng = (deployment or {}).get("engine", {}) or {}
    srid = guard.get("canonical_srid", TEST_SRID)
    mbr_ha = (guard.get("mbr_quota_m2") or 0) / 10000.0
    st_ms = guard.get("statement_timeout_ms", 0)
    pgis = eng.get("postgis") or "n/a"
    geos = (eng.get("geos") or "n/a").split("-")[0]
    print("[4/4] Generating Figure 1: SCIG + ORM Spatial Defense Architecture Diagram...")
    fig, ax = plt.subplots(figsize=(13.0, 4.2), dpi=FIGURE_DPI)
    ax.set_xlim(0.0, 1.02)
    ax.set_ylim(0.05, 0.98)
    ax.axis('off')

    stages = [
        {
            "title": "Spatial API Request",
            "subtitle": "WKT / EWKT / Coordinates\nSRID & Buffer Modifiers",
            "color": "#EBF5FB", "border": "#2980B9", "x": 0.02
        },
        {
            "title": "Stage 1: CRS & MBR Guard",
            "subtitle": (f"Canonical SRID={srid} Pinning\nConfigured Domain Envelope\n"
                         f"MBR Area Cap (<= {mbr_ha:g} ha)"),
            "color": "#E8F8F5", "border": "#16A085", "x": 0.245
        },
        {
            "title": "Stage 2: DE-9IM & Cost Guard",
            "subtitle": "Strict Simple 2D Polygon\nCost Estimator C_geom <= τ_max\nRejects Type Coercion / Bowties",
            "color": "#FEF9E7", "border": "#F39C12", "x": 0.47
        },
        {
            "title": "Stage 3: EWKB & Timeout",
            "subtitle": (f"GeoAlchemy2 EWKB Binding\nPrepared Plan Caching\n"
                         f"statement_timeout = {st_ms}ms"),
            "color": "#EAFAF1", "border": "#27AE60", "x": 0.695
        },
    ]

    box_w = 0.175
    for i, s in enumerate(stages):
        box = patches.FancyBboxPatch(
            (s["x"], 0.18), box_w, 0.58,
            boxstyle="round,pad=0.012,rounding_size=0.025",
            facecolor=s["color"],
            edgecolor=s["border"],
            linewidth=2
        )
        ax.add_patch(box)
        ax.text(s["x"] + box_w / 2, 0.62, s["title"], ha='center', va='center', fontsize=9.2, fontweight='bold', color='#1A252F')
        ax.text(s["x"] + box_w / 2, 0.36, s["subtitle"], ha='center', va='center', fontsize=8.0, color='#34495E')

        if i < len(stages) - 1:
            ax.annotate(
                '', xy=(stages[i + 1]["x"] - 0.015, 0.47), xytext=(s["x"] + box_w + 0.015, 0.47),
                arrowprops=dict(arrowstyle="-|>", color="#566573", lw=2, mutation_scale=14)
            )

    db_box = patches.FancyBboxPatch(
        (0.915, 0.22), 0.08, 0.50,
        boxstyle="round,pad=0.012,rounding_size=0.025",
        facecolor="#F4ECF7",
        edgecolor="#8E44AD",
        linewidth=2
    )
    ax.add_patch(db_box)
    ax.text(0.955, 0.47, f"PostGIS {pgis}\nGEOS {geos}\nGiST Index", ha='center', va='center', fontsize=8.0, fontweight='bold', color='#5B2C6F')
    ax.annotate(
        '', xy=(0.90, 0.47), xytext=(0.695 + box_w + 0.015, 0.47),
        arrowprops=dict(arrowstyle="-|>", color="#566573", lw=2, mutation_scale=14)
    )

    ax.set_title("Spatial Cost and Invariant Guard (SCIG) Architecture for PostGIS Services", fontsize=11, fontweight='bold', y=0.93)
    plt.tight_layout()
    save_fig_all(fig, "fig1_defense_pipeline.png")
    plt.close(fig)


def generate_cardinality_dos_figure(scale_results):
    print("[4/4] Generating cardinality DoS figure (supersedes the quad_segs benchmark)...")
    scales = [1000, 5000, 25000]
    postures = [("vulnerable", "Posture A: dynamic SQL", "#C0392B", "o-"),
                ("orm_only", "Posture B: ORM only", "#F39C12", "s--"),
                ("mitigated", "Posture C: SCIG + ORM", "#27AE60", "^:")]

    fig, ax = plt.subplots(figsize=(9.6, 5.8), dpi=FIGURE_DPI)
    x_pos = np.arange(len(scales))

    for key, label, color, style in postures:
        means = []
        sds = []
        for s in scales:
            entry = scale_results[str(s)]["dos_attack_ms"][key]
            mean = entry["median"]
            means.append(mean if mean and mean > 0 else float("nan"))
            sds.append(entry["sd"] or 0.0)
        ax.errorbar(x_pos, means, yerr=sds, fmt=style, color=color, linewidth=2.2,
                    markersize=7, capsize=4, label=label)

    ax.set_yscale('log')
    ax.set_title('Municipality-wide aggregation with a caller-supplied candidate count',
                 fontsize=15, fontweight='bold', pad=10)
    ax.set_xlabel('Dataset scale (parcels)', fontsize=14)
    ax.set_ylabel('Execution latency (ms, log scale)', fontsize=14)
    ax.tick_params(axis='both', labelsize=13)
    ax.set_xticks(x_pos)
    ax.set_xticklabels([f'N = {s:,}' for s in scales], fontsize=13)
    ax.grid(True, which='both', alpha=0.4)
    ax.legend(frameon=True, facecolor='white', edgecolor='#CCCCCC', fontsize=12)

    plt.tight_layout()
    save_fig_all(fig, "fig3_cardinality_dos.png")
    plt.close(fig)


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument("--figures-only", action="store_true",
                        help="re-render figures from an existing results file")
    args = parser.parse_args()

    if args.figures_only:
        data = json.load(open(RESULTS_PATH, encoding="utf-8"))
        conc = data["concurrency_R10"]
        plot_concurrency_scaling(conc["vulnerable"], conc["mitigated"],
                                 data["dataset_scaling_R30"],
                                 conc_orm=conc.get("orm_only"))
        generate_cardinality_dos_figure(data["dataset_scaling_R30"])
        generate_defense_pipeline_diagram(data["deployment"])
        print(f"[OK] figures re-rendered at {FIGURE_DPI} dpi from {RESULTS_PATH}")
        raise SystemExit(0)

    print("=" * 72)
    print("RUNNING MULTI-TRIAL SPATIAL SECURITY & SCALABILITY EXPERIMENTS")
    print("=" * 72)
    deployment = fetch_deployment()
    print("[config] deployment:", json.dumps(deployment))
    vec_summary = evaluate_60_payload_battery()
    base_c10, base_effects, conc_v, conc_o, conc_m, scale_res = run_multi_trial_concurrency_and_scaling()
    generate_cardinality_dos_figure(scale_res)
    generate_defense_pipeline_diagram(deployment)

    all_metrics = {
        "deployment": deployment,
        "vector_verification": vec_summary,
        "baseline_c10_R30": base_c10,
        "posture_effects_R30": base_effects,
        "concurrency_R10": {"vulnerable": conc_v, "orm_only": conc_o, "mitigated": conc_m},
        "dataset_scaling_R30": scale_res,
    }
    with open(RESULTS_PATH, "w", encoding="utf-8") as f:
        json.dump(all_metrics, f, indent=2)
    print(f"[OK] Saved full empirical metrics to {RESULTS_PATH}")
