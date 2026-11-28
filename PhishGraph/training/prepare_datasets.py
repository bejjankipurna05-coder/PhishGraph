"""Step 1: prepare the URL dataset.

Two ways to run it (open PowerShell in the project folder, with the virtual environment active):

  A) Demo data (SAFE, SYNTHETIC - made up by a script):
        python -m training.prepare_datasets --synthetic 4000

  B) Real data (you download the files yourself, see README section "Real datasets"):
        python -m training.prepare_datasets --phishtank data/raw/verified_online.csv --tranco data/raw/top-1m.csv --max-per-class 20000

What it does: reads URLs, normalises them, removes duplicates, assigns labels, and splits train/val/test so that
the SAME registered domain never appears in two splits (this reduces data leakage).
Output: data/processed/urls.csv and data/processed/urls_meta.json
"""
import argparse
import random
import sys
from pathlib import Path

import numpy as np
import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from config import PROCESSED_DIR, RANDOM_SEED  # noqa: E402
from core.synthetic import make_url  # noqa: E402
from core.url_features import normalize_url, split_url  # noqa: E402
from training.common import now_iso, save_json  # noqa: E402


def group_split(df, seed, time_split=False):
    """Assign train/val/test (70/15/15). Whole registered domains go to ONE split only."""
    rng = np.random.RandomState(seed)
    df = df.copy()
    df["split"] = "train"
    if time_split and "date" in df and df["date"].notna().sum() > 0:
        phish = df[(df.label == 1) & df["date"].notna()].sort_values("date")
        n = len(phish)
        df.loc[phish.index[int(n * 0.7):int(n * 0.85)], "split"] = "val"
        df.loc[phish.index[int(n * 0.85):], "split"] = "test"
        rest = df[~df.index.isin(phish.index)]
    else:
        rest = df
    groups = np.array(sorted(rest["group"].unique().tolist()), dtype=object)
    rng.shuffle(groups)
    n = len(groups)
    val_g, test_g = set(groups[int(n * 0.7):int(n * 0.85)]), set(groups[int(n * 0.85):])
    for idx, g in rest["group"].items():
        if g in test_g:
            df.at[idx, "split"] = "test"
        elif g in val_g:
            df.at[idx, "split"] = "val"
    # a registered domain seen in test is removed from train/val of the SAME class (leak guard)
    test_groups = set(df[df.split == "test"]["group"])
    df = df[~((df.split != "test") & df["group"].isin(test_groups))]
    return df


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--synthetic", type=int, default=0, help="make N fake URLs (half phishing-like, half benign-like)")
    ap.add_argument("--phishtank", type=str, help="PhishTank CSV (needs a 'url' column, optional 'submission_time')")
    ap.add_argument("--tranco", type=str, help="Tranco CSV (rank,domain) used as benign comparison list")
    ap.add_argument("--max-per-class", type=int, default=20000)
    ap.add_argument("--time-split", action="store_true", help="split phishing rows by date (newest = test)")
    args = ap.parse_args()

    rows, source = [], "synthetic"
    if args.synthetic:
        rng = random.Random(RANDOM_SEED)
        for i in range(args.synthetic):
            label = i % 2
            rows.append({"url": make_url(label, rng), "label": label, "source": "synthetic_generator", "date": None})
    elif args.phishtank and args.tranco:
        source = "real"
        ph = pd.read_csv(args.phishtank)
        ph = ph.head(args.max_per_class)
        for _, r in ph.iterrows():
            rows.append({"url": r["url"], "label": 1, "source": "phishtank",
                         "date": r.get("submission_time", None)})
        tr = pd.read_csv(args.tranco, header=None, names=["rank", "domain"]).head(args.max_per_class)
        for _, r in tr.iterrows():
            rows.append({"url": "https://" + str(r["domain"]), "label": 0, "source": "tranco", "date": None})
    else:
        sys.exit("Choose --synthetic N   or   --phishtank FILE --tranco FILE   (see README)")

    df = pd.DataFrame(rows)
    df["url"] = df["url"].astype(str).map(normalize_url)
    df = df[df.url != ""].drop_duplicates(subset=["url"])
    df["group"] = df["url"].map(lambda u: split_url(u)["registered_domain"] or u)
    df["date"] = pd.to_datetime(df["date"], errors="coerce")
    df = group_split(df, RANDOM_SEED, args.time_split)

    PROCESSED_DIR.mkdir(parents=True, exist_ok=True)
    df.to_csv(PROCESSED_DIR / "urls.csv", index=False)
    meta = {"data_source": source, "created": now_iso(), "rows": int(len(df)),
            "per_split": df["split"].value_counts().to_dict(),
            "per_label": {str(k): int(v) for k, v in df["label"].value_counts().items()},
            "note": ("SYNTHETIC demo data made by a script. Metrics are NOT real-world results."
                     if source == "synthetic" else "Real public data. Verify licences and labels.")}
    save_json(PROCESSED_DIR / "urls_meta.json", meta)
    print("Saved", len(df), "rows ->", PROCESSED_DIR / "urls.csv")
    print(meta)


if __name__ == "__main__":
    main()
