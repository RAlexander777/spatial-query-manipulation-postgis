"""Statistical helpers shared by the experiment runners.

Repeated-trial benchmarks need more than a mean and a standard deviation: the
manuscript reports confidence intervals and effect sizes, so the estimators live
here once instead of being reimplemented per script.
"""
import math
import random
from typing import Iterable, List, Optional, Sequence


def bootstrap_ci(values: Sequence[float], confidence: float = 0.95,
                 resamples: int = 10000, seed: int = 20261019) -> Optional[dict]:
    """Percentile bootstrap confidence interval for the mean.

    A deterministic seed keeps the reported interval reproducible across runs.
    """
    vals = [v for v in values if v is not None and not math.isnan(v)]
    if len(vals) < 2:
        return None

    rng = random.Random(seed)
    n = len(vals)
    means = []
    for _ in range(resamples):
        means.append(sum(vals[rng.randrange(n)] for _ in range(n)) / n)
    means.sort()

    alpha = (1.0 - confidence) / 2.0
    lo = means[int(alpha * resamples)]
    hi = means[min(resamples - 1, int((1.0 - alpha) * resamples))]
    return {
        "low": round(lo, 3),
        "high": round(hi, 3),
        "half_width": round((hi - lo) / 2.0, 3),
        "resamples": resamples,
        "confidence": confidence,
    }


def cliffs_delta(xs: Sequence[float], ys: Sequence[float]) -> Optional[dict]:
    """Cliff's delta effect size between two independent samples.

    delta = P(X > Y) - P(X < Y), in [-1, 1]. Magnitude thresholds follow Romano et
    al.: negligible < 0.147, small < 0.33, medium < 0.474, large otherwise.
    """
    x = [v for v in xs if v is not None and not math.isnan(v)]
    y = [v for v in ys if v is not None and not math.isnan(v)]
    if not x or not y:
        return None

    gt = lt = 0
    for a in x:
        for b in y:
            if a > b:
                gt += 1
            elif a < b:
                lt += 1
    total = len(x) * len(y)
    delta = (gt - lt) / total

    magnitude = "negligible"
    ad = abs(delta)
    if ad >= 0.474:
        magnitude = "large"
    elif ad >= 0.33:
        magnitude = "medium"
    elif ad >= 0.147:
        magnitude = "small"

    return {"delta": round(delta, 3), "magnitude": magnitude, "n_x": len(x), "n_y": len(y)}


def mann_whitney_u(xs: Sequence[float], ys: Sequence[float]) -> Optional[dict]:
    """Two-sided Mann-Whitney U with normal approximation (no SciPy dependency)."""
    x = [v for v in xs if v is not None and not math.isnan(v)]
    y = [v for v in ys if v is not None and not math.isnan(v)]
    if not x or not y:
        return None

    combined = [(v, 0) for v in x] + [(v, 1) for v in y]
    combined.sort(key=lambda t: t[0])
    ranks = [0.0] * len(combined)
    i = 0
    while i < len(combined):
        j = i
        while j + 1 < len(combined) and combined[j + 1][0] == combined[i][0]:
            j += 1
        avg = (i + j) / 2.0 + 1.0
        for k in range(i, j + 1):
            ranks[k] = avg
        i = j + 1

    rank_x = sum(r for r, (_, g) in zip(ranks, combined) if g == 0)
    n1, n2 = len(x), len(y)
    u1 = rank_x - n1 * (n1 + 1) / 2.0
    u = min(u1, n1 * n2 - u1)

    mu = n1 * n2 / 2.0
    sigma = math.sqrt(n1 * n2 * (n1 + n2 + 1) / 12.0)
    if sigma == 0:
        return None
    z = (u - mu) / sigma
    p = math.erfc(abs(z) / math.sqrt(2.0))
    # Report a bound rather than 0.0 when separation is complete.
    p_reported = "<1e-6" if p < 1e-6 else round(p, 6)
    return {"u": round(u, 2), "z": round(z, 3), "p_value": p_reported}


def summarize(values: Iterable[float]) -> dict:
    """Mean, SD, median and bootstrap interval for a list of trial values."""
    vals: List[float] = [v for v in values if v is not None and not math.isnan(v)]
    if not vals:
        return {}
    n = len(vals)
    mean = sum(vals) / n
    sd = math.sqrt(sum((v - mean) ** 2 for v in vals) / (n - 1)) if n > 1 else 0.0
    ordered = sorted(vals)
    median = ordered[n // 2] if n % 2 else (ordered[n // 2 - 1] + ordered[n // 2]) / 2.0
    return {
        "mean": round(mean, 2),
        "sd": round(sd, 2),
        "median": round(median, 2),
        "min": round(ordered[0], 2),
        "max": round(ordered[-1], 2),
        "n": n,
        "ci95_bootstrap": bootstrap_ci(vals),
    }


def wilson_ci(successes: int, n: int, z: float = 1.96) -> Optional[dict]:
    """Wilson score interval for a proportion.

    Wilson is preferred over the normal approximation for detection and false-positive
    rates because it stays inside [0, 1] and remains informative at 0% and 100%.
    """
    if n <= 0:
        return None
    p = successes / n
    denom = 1.0 + z * z / n
    centre = (p + z * z / (2.0 * n)) / denom
    half = (z * math.sqrt(p * (1.0 - p) / n + z * z / (4.0 * n * n))) / denom
    return {
        "proportion": round(p, 4),
        "low": round(max(0.0, centre - half), 4),
        "high": round(min(1.0, centre + half), 4),
        "n": n,
        "successes": successes,
    }
