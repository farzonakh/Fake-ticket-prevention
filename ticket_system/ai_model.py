import csv
import math
from pathlib import Path

import joblib
from flask import current_app
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler


FEATURE_NAMES = [
    "scan_count_10m",
    "duplicate_after_use",
    "route_mismatch",
    "invalid_qr",
    "rejected_scan",
    "hour_sin",
    "hour_cos",
    "scanner_rejections_1h",
]

_SCORE_MIDPOINT = 0.12
_SCORE_HALFRANGE = 0.24
_CONTAMINATION = 0.05
_model_cache = None


def hour_to_cyclic(hour):
    angle = 2 * math.pi * hour / 24
    return math.sin(angle), math.cos(angle)


def load_training_rows(csv_path):
    rows = []
    with Path(csv_path).open("r", encoding="utf-8", newline="") as csv_file:
        reader = csv.DictReader(csv_file)
        for row in reader:
            rows.append(row)
    return rows


def rows_to_matrix(rows):
    matrix = []
    for row in rows:
        hour_sin, hour_cos = hour_to_cyclic(float(row["hour_of_day"]))
        feature_row = []
        for name in FEATURE_NAMES:
            if name == "hour_sin":
                feature_row.append(hour_sin)
            elif name == "hour_cos":
                feature_row.append(hour_cos)
            else:
                feature_row.append(float(row[name]))
        matrix.append(feature_row)
    return matrix


def train_isolation_forest(training_data_path, model_path):
    global _model_cache

    rows = load_training_rows(training_data_path)
    training_matrix = rows_to_matrix(rows)

    scaler = StandardScaler()
    scaled_matrix = scaler.fit_transform(training_matrix)

    model = IsolationForest(
        n_estimators=100,
        contamination=_CONTAMINATION,
        random_state=42,
    )
    model.fit(scaled_matrix)

    model_bundle = {
        "model": model,
        "scaler": scaler,
        "feature_names": FEATURE_NAMES,
    }

    Path(model_path).parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(model_bundle, model_path)

    _model_cache = model_bundle
    return model_bundle


def load_or_train_model():
    global _model_cache

    if _model_cache is not None:
        return _model_cache

    model_path = current_app.config["AI_MODEL_PATH"]
    training_data_path = current_app.config["AI_TRAINING_DATA_PATH"]

    if Path(model_path).exists():
        _model_cache = joblib.load(model_path)
        return _model_cache

    _model_cache = train_isolation_forest(training_data_path, model_path)
    return _model_cache


def normalize_ai_score(raw_score, is_anomaly):
    risk_score = int(round((_SCORE_MIDPOINT - raw_score) / _SCORE_HALFRANGE * 100))
    risk_score = max(0, min(100, risk_score))
    if is_anomaly:
        risk_score = max(risk_score, 75)
    return risk_score


def predict_fraud_risk(features):
    model_bundle = load_or_train_model()
    feature_names = model_bundle["feature_names"]
    feature_row = [[float(features.get(name, 0)) for name in feature_names]]

    scaled_row = model_bundle["scaler"].transform(feature_row)
    prediction = model_bundle["model"].predict(scaled_row)[0]
    raw_score = float(model_bundle["model"].decision_function(scaled_row)[0])
    is_anomaly = bool(prediction == -1)

    return {
        "ai_is_anomaly": is_anomaly,
        "ai_risk_score": int(normalize_ai_score(raw_score, is_anomaly)),
        "ai_raw_score": round(raw_score, 4),
        "features": {name: float(features.get(name, 0)) for name in feature_names},
    }
