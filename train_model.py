"""Synthetic security dataset generator and Random Forest risk model trainer."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, classification_report, f1_score
from sklearn.model_selection import train_test_split

import config


FEATURE_COLUMNS = [
    "role_level",
    "doc_sensitivity",
    "action_risk",
    "has_permission",
    "request_freq_24h",
    "prior_denied_count",
    "unusual_hour",
    "external_sharing",
    "bulk_access",
    "prompt_injection",
    "insider_anomaly_score",
]

RISK_LABEL_MAP = {0: "LOW", 1: "MEDIUM", 2: "HIGH"}


def generate_synthetic_dataset(
    n_samples: int = 1600,
    seed: int = 42,
    output_path: Path | str | None = None,
) -> pd.DataFrame:
    """Generate a reproducible synthetic training dataset for risk assessment."""
    rng = np.random.default_rng(seed)
    rows: list[dict[str, Any]] = []

    for _ in range(n_samples):
        role_level = int(rng.choice([1, 2, 3, 5], p=[0.35, 0.25, 0.28, 0.12]))
        doc_sensitivity = int(rng.choice([0, 1, 2, 3], p=[0.30, 0.30, 0.25, 0.15]))
        action_risk = int(rng.choice([0, 1, 2], p=[0.50, 0.30, 0.20]))

        # Realistic permission alignment
        if doc_sensitivity == 0:
            has_permission = 1
        elif doc_sensitivity == 1:
            has_permission = int(role_level >= 2 or rng.random() < 0.55)
        elif doc_sensitivity == 2:
            has_permission = int(role_level >= 3 or rng.random() < 0.25)
        else:
            # Restricted includes CEO, HR, and self-service row-scoped salary queries (action_risk == 0)
            has_permission = int(
                role_level == 5
                or (role_level == 3 and rng.random() < 0.40)
                or (action_risk == 0 and rng.random() < 0.25)
            )

        request_freq_24h = int(rng.integers(1, 12)) if rng.random() < 0.85 else int(rng.integers(15, 160))
        prior_denied_count = int(rng.integers(0, 2)) if rng.random() < 0.80 else int(rng.integers(2, 10))
        unusual_hour = int(rng.random() < 0.16)
        external_sharing = int(rng.random() < 0.10)
        bulk_access = int(rng.random() < 0.12)
        prompt_injection = int(rng.random() < 0.08)

        base_anom = 0.08 + 0.004 * min(request_freq_24h, 80) + 0.05 * min(prior_denied_count, 6)
        if unusual_hour:
            base_anom += 0.15
        if bulk_access:
            base_anom += 0.25
        insider_anomaly_score = round(float(np.clip(base_anom + rng.normal(0, 0.05), 0.0, 1.0)), 4)

        # Deterministic risk ground truth for synthetic training scenarios
        if (
            has_permission == 0
            or prompt_injection == 1
            or external_sharing == 1
            or (bulk_access == 1 and doc_sensitivity >= 2)
            or insider_anomaly_score >= 0.78
        ):
            label = 2  # HIGH
        elif (
            (doc_sensitivity >= 2 and action_risk == 2 and role_level < 5)
            or (unusual_hour == 1 and doc_sensitivity >= 2)
            or prior_denied_count >= 3
            or request_freq_24h >= 20
            or insider_anomaly_score >= 0.45
            or (bulk_access == 1 and doc_sensitivity == 1)
        ):
            label = 1  # MEDIUM
        else:
            label = 0  # LOW

        rows.append(
            {
                "role_level": role_level,
                "doc_sensitivity": doc_sensitivity,
                "action_risk": action_risk,
                "has_permission": has_permission,
                "request_freq_24h": request_freq_24h,
                "prior_denied_count": prior_denied_count,
                "unusual_hour": unusual_hour,
                "external_sharing": external_sharing,
                "bulk_access": bulk_access,
                "prompt_injection": prompt_injection,
                "insider_anomaly_score": insider_anomaly_score,
                "risk_label": label,
            }
        )

    df = pd.DataFrame(rows)
    target = Path(output_path) if output_path is not None else config.DATASET_PATH
    target.parent.mkdir(parents=True, exist_ok=True)
    df.to_csv(target, index=False)
    return df


def train_and_save_model(
    dataset_path: Path | str | None = None,
    model_path: Path | str | None = None,
    seed: int = 42,
) -> dict[str, Any]:
    """Train Random Forest risk classifier on synthetic dataset and persist with joblib."""
    ds_path = Path(dataset_path) if dataset_path is not None else config.DATASET_PATH
    if ds_path.exists():
        df = pd.read_csv(ds_path)
    else:
        df = generate_synthetic_dataset(seed=seed, output_path=ds_path)

    X = df[FEATURE_COLUMNS]
    y = df["risk_label"]

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.20, random_state=seed, stratify=y
    )

    clf = RandomForestClassifier(
        n_estimators=150,
        max_depth=12,
        min_samples_split=4,
        class_weight="balanced",
        random_state=seed,
        n_jobs=-1,
    )
    clf.fit(X_train, y_train)

    y_pred = clf.predict(X_test)
    acc = float(accuracy_score(y_test, y_pred))
    macro_f1 = float(f1_score(y_test, y_pred, average="macro"))
    report = classification_report(
        y_test,
        y_pred,
        target_names=["LOW", "MEDIUM", "HIGH"],
        output_dict=True,
    )
    importances = {
        feat: round(float(imp), 4)
        for feat, imp in sorted(
            zip(FEATURE_COLUMNS, clf.feature_importances_),
            key=lambda x: x[1],
            reverse=True,
        )
    }

    bundle = {
        "model": clf,
        "feature_names": FEATURE_COLUMNS,
        "label_map": RISK_LABEL_MAP,
        "metrics": {
            "synthetic_test_accuracy": round(acc, 4),
            "synthetic_macro_f1": round(macro_f1, 4),
            "train_samples": len(X_train),
            "test_samples": len(X_test),
            "classification_report": report,
        },
        "feature_importances": importances,
        "disclaimer": (
            "Metrics reflect performance on a reproducible synthetic dataset for risk calibration only "
            "and do not constitute proof of real-world security effectiveness."
        ),
    }

    out_model = Path(model_path) if model_path is not None else config.MODEL_PATH
    out_model.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(bundle, out_model)
    return bundle


if __name__ == "__main__":
    config.ensure_directories()
    df_gen = generate_synthetic_dataset()
    result = train_and_save_model()
    print(f"Generated dataset rows: {len(df_gen)}")
    print(f"Synthetic test accuracy: {result['metrics']['synthetic_test_accuracy']:.4f}")
    print(f"Synthetic macro F1: {result['metrics']['synthetic_macro_f1']:.4f}")
    print("Top features:", list(result["feature_importances"].items())[:5])
