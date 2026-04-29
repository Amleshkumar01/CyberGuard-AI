import os
from typing import Tuple

import joblib
import pandas as pd

from .feature_engine import FeatureEngine


class FlowPredictor:
    def __init__(self, model_path: str):
        if not os.path.isfile(model_path):
            raise FileNotFoundError(f"Model not found: {model_path}")
        self.bundle = joblib.load(model_path)
        self.model = self.bundle.get("model", self.bundle) if isinstance(self.bundle, dict) else self.bundle
        self.feature_order = (
            self.bundle.get("feature_order", FeatureEngine.FEATURE_ORDER)
            if isinstance(self.bundle, dict)
            else FeatureEngine.FEATURE_ORDER
        )
        self.n_features_in = int(getattr(self.model, "n_features_in_", len(self.feature_order)))
        self.model_feature_names = list(getattr(self.model, "feature_names_in_", []))

    def _vectorize(self, features: dict):
        # Preferred: model/bundle-defined feature list for flow model.
        if self.feature_order and len(self.feature_order) == self.n_features_in:
            return [float(features.get(name, 0.0)) for name in self.feature_order], self.feature_order

        # Backward compatibility: old 4-feature packet model.
        if self.n_features_in == 4:
            compat_order = ["avg_packet_size", "flow_duration", "total_bytes", "protocol"]
            return [float(features.get(name, 0.0)) for name in compat_order], compat_order

        # Fallback: align with estimator expected feature count.
        base = [float(features.get(name, 0.0)) for name in FeatureEngine.FEATURE_ORDER]
        if len(base) >= self.n_features_in:
            return base[: self.n_features_in], FeatureEngine.FEATURE_ORDER[: self.n_features_in]
        padded = base + [0.0] * (self.n_features_in - len(base))
        padded_names = FeatureEngine.FEATURE_ORDER + [
            f"pad_{i}" for i in range(self.n_features_in - len(FeatureEngine.FEATURE_ORDER))
        ]
        return padded, padded_names

    def predict(self, features: dict) -> Tuple[str, float]:
        vector, names = self._vectorize(features)
        # Use DataFrame with columns to avoid sklearn feature-name warnings.
        if self.model_feature_names and len(self.model_feature_names) == len(vector):
            x = pd.DataFrame([vector], columns=self.model_feature_names)
        else:
            x = pd.DataFrame([vector], columns=names)

        raw = self.model.predict(x)[0]
        label = str(raw).lower()
        if label not in ("attack", "normal"):
            label = "attack" if label in ("1", "1.0", "malicious", "anomaly", "intrusion") else "normal"
        score = 0.0
        if hasattr(self.model, "predict_proba"):
            probs = self.model.predict_proba(x)[0]
            # For binary classifiers, assume attack score is max non-normal class probability
            if len(probs) > 1:
                score = float(max(probs))
            else:
                score = float(probs[0])
        return label, score

