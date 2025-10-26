#!/usr/bin/env python3

"""
=========================================
Hash Algorithm Benchmark Testing
=========================================

Usage:
  python3 hash_bench.py --iters 1000 --size 1024 --save plot.png

Algorithms tested (via cryptography.hazmat.primitives.hashes):
  - MD5            (insecure; for testing only)
  - SHA1           (insecure; for testing only)
  - SHA224, SHA256, SHA384, SHA512
  - SHA3_224, SHA3_256, SHA3_384, SHA3_512
  - BLAKE2s (256-bit), BLAKE2b (512-bit)

Requirements:
  pip install cryptography matplotlib
"""

import os
import time
import argparse
import statistics as stats
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.backends import default_backend

import matplotlib.pyplot as plt

ALGORITHMS = [
    ("MD5", hashes.MD5()),
    ("SHA1", hashes.SHA1()),
    ("SHA224", hashes.SHA224()),
    ("SHA256", hashes.SHA256()),
    ("SHA384", hashes.SHA384()),
    ("SHA512", hashes.SHA512()),
    ("SHA3_224", hashes.SHA3_224()),
    ("SHA3_256", hashes.SHA3_256()),
    ("SHA3_384", hashes.SHA3_384()),
    ("SHA3_512", hashes.SHA3_512()),
    ("BLAKE2s_256", hashes.BLAKE2s(digest_size=32)),
    ("BLAKE2b_512", hashes.BLAKE2b(digest_size=64)),
]


# ---------------- Benchmark ----------------
def bench(iters: int, msg_size: int, warmup: int = 5):
    """
    Returns:
      results: dict[name] = list of per-iteration elapsed times in nanoseconds
    """
    backend = default_backend()
    results = {name: [] for name, _ in ALGORITHMS}

    # Optional warm-up to stabilize CPU frequency/caches
    for _ in range(max(0, warmup)):
        m = os.urandom(msg_size)
        for _, algo in ALGORITHMS:
            h = hashes.Hash(algo, backend=backend)
            h.update(m)
            h.finalize()

    # Real runs
    for _ in range(iters):
        m = os.urandom(msg_size)
        for name, algo in ALGORITHMS:
            t0 = time.perf_counter_ns()
            h = hashes.Hash(algo, backend=backend)
            h.update(m)
            _ = h.finalize()
            t1 = time.perf_counter_ns()
            results[name].append(t1 - t0)

    return results


# ---------------- Reporting & Plotting ----------------
def summarize(results):
    rows = []
    for name, _ in ALGORITHMS:
        ns_list = results[name]
        mean_ns = stats.fmean(ns_list)
        stdev_ns = stats.pstdev(ns_list) if len(ns_list) > 1 else 0.0
        rows.append((name, mean_ns, stdev_ns, len(ns_list)))
    # sort by mean ascending (faster first)
    rows.sort(key=lambda r: r[1])
    return rows


def print_table(rows):
    print("\n=== Hash timing results (lower is faster) ===")
    print(f"{'Algorithm':<12}  {'Mean (µs)':>12}  {'StdDev (µs)':>12}  {'Samples':>8}")
    for name, mean_ns, stdev_ns, n in rows:
        mean_us = mean_ns / 1_000.0
        stdev_us = stdev_ns / 1_000.0
        print(f"{name:<12}  {mean_us:12.3f}  {stdev_us:12.3f}  {n:8d}")


def plot_bar(rows, title, save_path=None, show=True):
    labels = [r[0] for r in rows]
    means_us = [r[1] / 1_000.0 for r in rows]
    std_us = [r[2] / 1_000.0 for r in rows]

    plt.figure(figsize=(10, 6))
    plt.title(title)
    x = range(len(labels))
    plt.bar(x, means_us, yerr=std_us, capsize=4)  # do not set explicit colors
    plt.xticks(list(x), labels, rotation=45, ha="right")
    plt.ylabel("Average time per hash (µs)")
    plt.tight_layout()

    if save_path:
        plt.savefig(save_path, dpi=150)
        print(f"[+] Plot saved to: {save_path}")
    if show:
        plt.show()


# ---------------- CLI ----------------
def main():
    p = argparse.ArgumentParser(
        description="Benchmark cryptographic hash functions (cryptography library)."
    )
    p.add_argument(
        "--iters",
        type=int,
        default=1000,
        help="Iterations per algorithm (default: 1000)",
    )
    p.add_argument(
        "--size",
        type=int,
        default=1024,
        help="Random message size in bytes per iteration (default: 1024)",
    )
    p.add_argument(
        "--warmup",
        type=int,
        default=5,
        help="Warm-up iterations (not timed). Default: 5",
    )
    p.add_argument(
        "--save",
        type=Path,
        help="Optional file path to save the plot (e.g., results.png)",
    )
    p.add_argument(
        "--no-show", action="store_true", help="Do not display the plot window."
    )
    args = p.parse_args()

    results = bench(iters=args.iters, msg_size=args.size, warmup=args.warmup)
    rows = summarize(results)
    print_table(rows)

    title = f"Hash benchmark — {args.iters} iters, {args.size}B messages"
    plot_bar(
        rows,
        title,
        save_path=str(args.save) if args.save else None,
        show=not args.no_show,
    )

    print("Runs will depend on your OS/CPU. Consider multiple runs for consistency.")


if __name__ == "__main__":
    main()
