"""AI-assisted behavior classifier. Uses synthetic starter data; not a production-trained model."""
from __future__ import annotations
import os, time
from collections import deque
from pathlib import Path
import numpy as np
from sklearn.ensemble import RandomForestClassifier, IsolationForest
import joblib

MODEL_FILE = Path(__file__).resolve().parent / "ransomware_ai_model.pkl"
SUSPICIOUS_EXTENSIONS = {'.locked', '.encrypted', '.enc', '.crypted', '.ransom', '.crypto', '.wncry', '.wcry'}
FEATURE_NAMES = ["Modifications/sec", "Renames/sec", "Deletions/sec", "Files observed", "Suspicious extension count", "Burst rate"]

class RansomwareAIDetector:
    def __init__(self, model_path=MODEL_FILE):
        self.model_path = Path(model_path)
        self.events = deque(maxlen=2000)
        self.classifier, self.anomaly_detector = self._load_or_train_models()

    def record_event(self, event_type, file_path):
        kind = (event_type or '').lower()
        if kind not in {'create','created','modify','modified','rename','renamed','delete','deleted'}: return
        ext = Path(file_path or '').suffix.lower()
        self.events.append({'timestamp': time.time(), 'type': kind, 'suspicious': int(ext in SUSPICIOUS_EXTENSIONS)})

    def extract_features(self, time_window=10):
        now = time.time()
        recent = [e for e in self.events if now-e['timestamp'] <= time_window]
        if not recent: return np.zeros((1, 6))
        mods = sum(e['type'] in {'create','created','modify','modified'} for e in recent) / max(1,time_window)
        renames = sum(e['type'] in {'rename','renamed'} for e in recent) / max(1,time_window)
        deletes = sum(e['type'] in {'delete','deleted'} for e in recent) / max(1,time_window)
        timestamps = [int(e['timestamp']) for e in recent]
        burst = max((timestamps.count(t) for t in set(timestamps)), default=0)
        return np.array([[mods, renames, deletes, len(recent), sum(e['suspicious'] for e in recent), burst]], dtype=float)

    @staticmethod
    def _training_data():
        rng = np.random.default_rng(42)
        X, y = [], []
        for _ in range(500):
            X.append([rng.uniform(0,2),rng.uniform(0,1),rng.uniform(0,.5),rng.integers(0,10),0,rng.integers(1,3)]); y.append(0)
            X.append([rng.uniform(2,8),rng.uniform(1,5),rng.uniform(.5,4),rng.integers(10,35),rng.integers(0,2),rng.integers(3,9)]); y.append(1)
            X.append([rng.uniform(8,30),rng.uniform(5,25),rng.uniform(4,20),rng.integers(35,100),rng.integers(1,10),rng.integers(8,30)]); y.append(2)
        return np.asarray(X), np.asarray(y)

    def _load_or_train_models(self):
        if self.model_path.exists():
            try: return joblib.load(self.model_path)
            except Exception: self.model_path.unlink(missing_ok=True)
        X,y = self._training_data()
        clf = RandomForestClassifier(n_estimators=120, random_state=42, class_weight='balanced')
        clf.fit(X,y)
        iso = IsolationForest(contamination=0.12, random_state=42).fit(X)
        try: joblib.dump((clf,iso), self.model_path)
        except OSError: pass
        return clf,iso

    @staticmethod
    def heuristic_label(features):
        mods, renames, deletes, count, susp, burst = features[0]
        if susp > 0 or (mods > 8 and renames > 4) or burst > 12: return 'RANSOMWARE'
        if mods > 2 or renames > 1.5 or deletes > 1 or burst > 5: return 'SUSPICIOUS'
        return 'NORMAL'

    def analyze_activity(self):
        features = self.extract_features()
        probs = self.classifier.predict_proba(features)[0]
        idx = int(np.argmax(probs)); labels = {0:'NORMAL',1:'SUSPICIOUS',2:'RANSOMWARE'}
        raw = float(self.anomaly_detector.decision_function(features)[0])
        anomaly = float(np.clip(0.5-raw, 0, 1))
        heuristic = self.heuristic_label(features)
        base = {'NORMAL': 5, 'SUSPICIOUS': 45, 'RANSOMWARE': 85}[heuristic]
        adapted = min(100.0, base * (1 + anomaly*.5) * float(probs[idx]))
        return {'ai_prediction':labels[idx], 'confidence':round(float(probs[idx])*100,1),
                'anomaly_score':round(anomaly,2), 'adapted_risk_score':round(adapted,2),
                'heuristic_prediction':heuristic, 'features':features[0].round(2).tolist()}
