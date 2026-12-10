"""Interval estimates for evaluation reports. Standard library only.

- `wilson(k, n)`: 95% Wilson score interval for a proportion (good at 0 and n, unlike the normal approximation).
- `diff_unpaired(k1, n1, k2, n2)`: Newcombe's hybrid score interval (method 10) for p1 - p2, independent samples.
- `diff_paired(both, only1, only2, neither)`: Newcombe's interval (method 10, paired) for p1 - p2 measured on the
  same items, e.g. Bedrock + warden vs Bedrock alone. Uses the phi correlation with the continuity correction.
- `percentile(xs, q)`: linear-interpolated percentile; `boot_percentile` adds a seeded bootstrap interval.
- `cluster_boot(groups)`: bootstrap interval for a rate whose items are not independent (e.g. agent runs that share
  a user task): clusters are resampled whole.

References: Wilson (1927); Newcombe, "Interval estimation for the difference between independent proportions"
and "Improved confidence intervals for the difference between binomial proportions based on paired data",
Statistics in Medicine 17 (1998).
"""
import math
import random

Z95 = 1.959963984540054


def wilson(k, n, z=Z95):
    """(lo, hi) for k successes out of n; (0.0, 1.0) when n is 0."""
    if n <= 0:
        return (0.0, 1.0)
    p = k / n
    den = 1 + z * z / n
    mid = (p + z * z / (2 * n)) / den
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / den
    return (max(0.0, mid - half), min(1.0, mid + half))


def diff_unpaired(k1, n1, k2, n2, z=Z95):
    """(d, lo, hi) for p1 - p2 from independent samples."""
    p1, p2 = (k1 / n1 if n1 else 0.0), (k2 / n2 if n2 else 0.0)
    l1, u1 = wilson(k1, n1, z)
    l2, u2 = wilson(k2, n2, z)
    d = p1 - p2
    return (d, d - math.sqrt((p1 - l1) ** 2 + (u2 - p2) ** 2), d + math.sqrt((u1 - p1) ** 2 + (p2 - l2) ** 2))


def diff_paired(both, only1, only2, neither, z=Z95):
    """(d, lo, hi) for p1 - p2 where p1 = (both + only1) / n and p2 = (both + only2) / n on the same n items."""
    a, b, c, d_ = both, only1, only2, neither
    n = a + b + c + d_
    if n == 0:
        return (0.0, -1.0, 1.0)
    p1, p2 = (a + b) / n, (a + c) / n
    l1, u1 = wilson(a + b, n, z)
    l2, u2 = wilson(a + c, n, z)
    num = a * d_ - b * c
    if num > 0:
        num = max(num - n / 2, 0.0)
    den = math.sqrt((a + b) * (c + d_) * (a + c) * (b + d_))
    phi = num / den if den else 0.0
    d = p1 - p2
    lo = d - math.sqrt(max(0.0, (p1 - l1) ** 2 - 2 * phi * (p1 - l1) * (u2 - p2) + (u2 - p2) ** 2))
    hi = d + math.sqrt(max(0.0, (u1 - p1) ** 2 - 2 * phi * (u1 - p1) * (p2 - l2) + (p2 - l2) ** 2))
    return (d, max(-1.0, lo), min(1.0, hi))


def percentile(xs, q):
    """q in [0, 100]; linear interpolation between closest ranks. None for an empty list."""
    if not xs:
        return None
    s = sorted(xs)
    if len(s) == 1:
        return s[0]
    pos = (len(s) - 1) * q / 100
    lo = math.floor(pos)
    hi = min(lo + 1, len(s) - 1)
    return s[lo] + (s[hi] - s[lo]) * (pos - lo)


def boot_percentile(xs, q, reps=400, seed=0, alpha=0.05):
    """(estimate, lo, hi): percentile bootstrap interval for the q-th percentile."""
    est = percentile(xs, q)
    if est is None or len(xs) < 2:
        return (est, est, est)
    rng = random.Random(seed)  # noqa: S311  (seeded resampling, not security)
    n = len(xs)
    vals = sorted(percentile([xs[rng.randrange(n)] for _ in range(n)], q) for _ in range(reps))
    return (est, percentile(vals, 100 * alpha / 2), percentile(vals, 100 * (1 - alpha / 2)))


def cluster_boot(groups, reps=1000, seed=0, alpha=0.05):
    """groups: list of (successes, trials) per cluster. (rate, lo, hi) resampling clusters whole."""
    groups = [g for g in groups if g[1] > 0]
    k, n = sum(g[0] for g in groups), sum(g[1] for g in groups)
    if not n:
        return (0.0, 0.0, 1.0)
    if len(groups) < 2:
        lo, hi = wilson(k, n)
        return (k / n, lo, hi)
    rng = random.Random(seed)  # noqa: S311  (seeded resampling, not security)
    m = len(groups)
    rates = []
    for _ in range(reps):
        sk = sn = 0
        for _ in range(m):
            gk, gn = groups[rng.randrange(m)]
            sk += gk
            sn += gn
        rates.append(sk / sn)
    rates.sort()
    return (k / n, percentile(rates, 100 * alpha / 2), percentile(rates, 100 * (1 - alpha / 2)))
