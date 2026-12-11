"""Measure the concurrency curve for the three postures and store it in the results file.

The original run recorded only postures A and C at each concurrency level, so Posture B
was absent from the concurrency panel. This script measures the missing curve (and
re-measures the other two for a like-for-like comparison) without touching the baseline
or the scaling tables.
"""
import json
import os
import statistics
import sys

ROOT = r"C:\Users\RODRIGO\Desktop\DOCTORADO\CURSOS\Segundo Semestre\CIBERSEGURIDAD\PROYECTO_INVESTIGACIÓN"
sys.path.insert(0, ROOT)
import run_doctoral_experiments as R  # noqa: E402

LEVELS = [1, 5, 10, 25, 50, 75, 100]
REPS = 10
REQUESTS = 60

POSTURES = [
    ("vulnerable", "/vulnerable", "150"),
    ("orm_only", "/ablation/orm_only", 150.0),
    ("mitigated", "/mitigated", 150.0),
]


def params(distancia):
    return {"x": R.LIMA_X, "y": R.LIMA_Y, "distancia": distancia,
            "sector": R.TEST_SECTOR, "srid": R.TEST_SRID}


def curve(prefix, dist):
    out = {"clients": LEVELS, "rps_mean": [], "rps_sd": [],
           "p50_mean": [], "p99_mean": [], "p99_sd": []}
    for c in LEVELS:
        trials = [R.run_single_batch(f"{R.API_BASE}{prefix}/predios/radio",
                                     params(dist), REQUESTS, c) for _ in range(REPS)]
        out["rps_mean"].append(statistics.mean(t["rps"] for t in trials))
        out["rps_sd"].append(statistics.stdev(t["rps"] for t in trials))
        out["p50_mean"].append(statistics.mean(t["p50"] for t in trials))
        out["p99_mean"].append(statistics.mean(t["p99"] for t in trials))
        out["p99_sd"].append(statistics.stdev(t["p99"] for t in trials))
        print(f"  {prefix:<24} c={c:<4} rps={out['rps_mean'][-1]:7.1f} "
              f"p50={out['p50_mean'][-1]:6.2f} p99={out['p99_mean'][-1]:7.2f}")
    return out


def main():
    R.seed_scale(487)
    new = {}
    for key, prefix, dist in POSTURES:
        print(f"[posture] {key}")
        new[key] = curve(prefix, dist)

    path = os.path.join(ROOT, R.RESULTS_PATH)
    data = json.load(open(path, encoding="utf-8"))
    data["concurrency_R10"] = new
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)
    print(f"[OK] concurrency curve for {list(new)} written to {path}")


if __name__ == "__main__":
    main()
