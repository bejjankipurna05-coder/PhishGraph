"""Step 2: train the URL models and compare them (Logistic Regression, Random Forest, XGBoost).

Run:  python -m training.train_url_models
Reads  data/processed/urls.csv   (made by prepare_datasets)
Writes models/url_model.joblib   (best model by VALIDATION F1)
       models/url_metrics.json   (test results for every model)
"""
import sys
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler
from xgboost import XGBClassifier

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from config import MODEL_DIR, PROCESSED_DIR, RANDOM_SEED  # noqa: E402
from core.url_features import FEATURE_NAMES, feature_vector  # noqa: E402
from training.common import Timer, compute_metrics, now_iso, save_json  # noqa: E402


def main():
    csv = PROCESSED_DIR / "urls.csv"
    if not csv.exists():
        sys.exit("data/processed/urls.csv not found. Run:  python -m training.prepare_datasets --synthetic 4000")
    df = pd.read_csv(csv)
    meta = pd.read_json(PROCESSED_DIR / "urls_meta.json", typ="series").to_dict()
    X = np.array([feature_vector(u) for u in df["url"]], dtype=float)
    y = df["label"].values
    tr, va, te = (df.split == "train").values, (df.split == "val").values, (df.split == "test").values
    print(f"train={tr.sum()} val={va.sum()} test={te.sum()}  data_source={meta['data_source']}")

    models = {
        "Logistic Regression": make_pipeline(StandardScaler(), LogisticRegression(max_iter=2000, random_state=RANDOM_SEED)),
        "Random Forest": RandomForestClassifier(n_estimators=200, random_state=RANDOM_SEED, n_jobs=1),
        "XGBoost": XGBClassifier(n_estimators=200, max_depth=5, learning_rate=0.1, eval_metric="logloss",
                                 random_state=RANDOM_SEED, n_jobs=1),
    }
    results, best_name, best_val_f1 = {}, None, -1
    for name, model in models.items():
        with Timer() as t_fit:
            model.fit(X[tr], y[tr])
        with Timer() as t_pred:
            p_test = model.predict_proba(X[te])[:, 1]
        p_val = model.predict_proba(X[va])[:, 1]
        m = compute_metrics(y[te], p_test)
        val_f1 = compute_metrics(y[va], p_val)["f1"]
        m["val_f1"] = val_f1
        m["train_seconds"] = round(t_fit.seconds, 3)
        m["predict_ms_per_url"] = round(1000 * t_pred.seconds / max(te.sum(), 1), 4)
        results[name] = m
        print(f"{name:20s} F1={m['f1']} AUC={m['roc_auc']} FPR={m['false_positive_rate']}")
        if val_f1 > best_val_f1:
            best_name, best_val_f1 = name, val_f1

    MODEL_DIR.mkdir(exist_ok=True)
    benign_median = np.median(X[tr][y[tr] == 0], axis=0).tolist()  # used by the explanation ("what if this looked normal?")
    joblib.dump({"model": models[best_name], "name": best_name, "features": FEATURE_NAMES,
                 "benign_median": benign_median}, MODEL_DIR / "url_model.joblib")
    save_json(MODEL_DIR / "url_metrics.json", {
        "trained_at": now_iso(), "data_source": meta["data_source"], "dataset_note": meta["note"],
        "split_method": "grouped by registered domain (no domain appears in two splits)",
        "n_train": int(tr.sum()), "n_val": int(va.sum()), "n_test": int(te.sum()),
        "best_model_by_validation_f1": best_name, "models": results})
    print("Best model (validation F1):", best_name, "-> saved models/url_model.joblib")


if __name__ == "__main__":
    main()
