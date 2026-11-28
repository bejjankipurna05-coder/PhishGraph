"""Feature 1 (new): measure detection latency and resource use of any function.

Reports, for one callable run several times:
  * latency in milliseconds: mean, median, 95th percentile, min, max
  * CPU use: CPU seconds used by THIS process divided by wall-clock seconds (1.0 = one full core)
  * memory: process RSS before/after (MB) and the peak Python allocation during one extra run (MB)

Nothing here changes how detection works. It only wraps a function call and measures it.
"""
import statistics
import time
import tracemalloc

import psutil


def _percentile(sorted_values, pct):
    if not sorted_values:
        return None
    k = (len(sorted_values) - 1) * pct / 100.0
    lo, hi = int(k), min(int(k) + 1, len(sorted_values) - 1)
    return sorted_values[lo] + (sorted_values[hi] - sorted_values[lo]) * (k - lo)


def measure(fn, repeats=30, warmup=3):
    """Run fn() `warmup` times (not counted), then `repeats` timed runs. Returns a plain dict."""
    repeats = max(1, int(repeats))
    proc = psutil.Process()
    for _ in range(max(0, int(warmup))):
        fn()

    rss_before = proc.memory_info().rss
    cpu_before = sum(proc.cpu_times()[:2])
    wall_before = time.perf_counter()
    times_ms = []
    for _ in range(repeats):
        t = time.perf_counter()
        fn()
        times_ms.append((time.perf_counter() - t) * 1000.0)
    wall = time.perf_counter() - wall_before
    cpu_used = sum(proc.cpu_times()[:2]) - cpu_before
    rss_after = proc.memory_info().rss

    tracemalloc.start()          # separate run so tracing overhead never pollutes the latency numbers
    fn()
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    s = sorted(times_ms)
    return {
        "repeats": repeats,
        "latency_ms": {"mean": round(statistics.fmean(s), 3), "median": round(statistics.median(s), 3),
                       "p95": round(_percentile(s, 95), 3), "min": round(s[0], 3), "max": round(s[-1], 3)},
        "cpu_cores_used": round(cpu_used / wall, 3) if wall > 0 else None,
        "memory_mb": {"rss_before": round(rss_before / 1e6, 1), "rss_after": round(rss_after / 1e6, 1),
                      "rss_change": round((rss_after - rss_before) / 1e6, 2),
                      "python_peak_one_run": round(peak / 1e6, 3)},
        "system": {"cpu_count": psutil.cpu_count(), "total_ram_gb": round(psutil.virtual_memory().total / 1e9, 1)},
    }
