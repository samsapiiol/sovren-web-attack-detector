import csv
import io
import json
import math
import random
import re
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional, Tuple
from urllib.parse import unquote_plus

from .dataset import DATASET_PATH, load_dataset, sync_seed_samples

MODEL_PATH = Path(__file__).resolve().parents[2] / "data" / "trained_model.json"

TOKEN_RE = re.compile(
    r"<\?php|<\?=|</?[A-Za-z][A-Za-z0-9_]*|[A-Za-z0-9_]+|'|\"|--|/\*|\*/|\.\./|\.\.%2f|%2e%2e|%2e|&&|\|\||\$\(|\||;|=|\(|\)|<|>|`|#|burst_attempt|\.env|\.git|\.php|\.phtml|\.sh",
    re.I,
)

# ── Offline Deterministic Heuristic Rules (Zero-Latency Pre-ML Layer) ─────────

_XSS_PATTERNS = [
    re.compile(r"<\s*script\b[^>]*>", re.I),
    re.compile(r"</\s*script\s*>", re.I),
    re.compile(r"\bjavascript\s*:", re.I),
    re.compile(r"\bon(?:error|load|focus|mouseover|mouseenter|click|toggle|start|submit|input)\s*=", re.I),
    re.compile(r"<\s*(?:img|svg|iframe|object|embed|video|audio|body|details|marquee|link)\b[^>]*(?:onerror|onload|srcdoc|javascript:|data\s*=)", re.I),
    re.compile(r"\bdocument\s*\.\s*(?:cookie|domain|write)\b", re.I),
    re.compile(r"\b(?:alert|prompt|confirm)\s*\(", re.I),
    re.compile(r"expression\s*\(", re.I),
]

_CMDI_PATTERNS = [
    re.compile(r"(?:;|&&|\|\||\||`)\s*(?:/bin/(?:sh|bash|dash)|cat|ls|id|whoami|uname|pwd|nc|ncat|netcat|curl|wget|bash|sh|python\d*|perl|ruby|php|ping|echo|chmod|chown|rm|powershell|cmd\.exe)\b", re.I),
    re.compile(r"\$\(\s*(?:id|whoami|uname|cat|ls|curl|wget|bash|sh|python\d*|echo)\b[^)]*\)", re.I),
    re.compile(r"`\s*(?:id|whoami|uname|cat|ls|curl|wget|bash|sh|pwd)[^`]*`", re.I),
    re.compile(r"<\?(?:php|=)\b", re.I),
    re.compile(r"\b(?:shell_exec|passthru|proc_open|popen|pcntl_exec)\s*\(", re.I),
    re.compile(r"\bfilename\s*=\s*[^\s]+\.(?:php\d*|phtml|phar|jsp|jspx|asp|aspx|sh|bash|bat|cmd|ps1|exe|cgi|pl)\b", re.I),
    re.compile(r"/uploads/[^\s?#]+\.(?:php\d*|phtml|phar|jsp|jspx|asp|aspx|sh|bash|bat|cmd|ps1|exe|cgi|pl)\b", re.I),
]

_SQLI_PATTERNS = [
    re.compile(r"(?:'|\")\s*(?:or|and)\s+(?:'?\d+'?\s*=\s*'?\d+'?|'[^']*'\s*=\s*'[^']*')", re.I),
    re.compile(r"\bunion\s+(?:all\s+)?select\b", re.I),
    re.compile(r";\s*(?:drop|delete|insert|update|alter|exec)\b", re.I),
    re.compile(r"\b(?:sleep|benchmark)\s*\(\s*\d+\s*\)|\bwaitfor\s+delay\b|\bxp_cmdshell\b", re.I),
    re.compile(r"\binformation_schema\b", re.I),
]

_TRAVERSAL_PATTERNS = [
    re.compile(r"(?:\.\./|\.\.\\|%2e%2e%2f|%2e%2e/|%252e%252e|\.\.%2f)", re.I),
    re.compile(r"(?:/etc/(?:passwd|shadow|hosts|group)|/proc/self/environ|windows/win\.ini)", re.I),
    re.compile(r"(?:^|\s|/)(\.env|\.git/(?:config|head)|wp-config\.php(?:\.bak)?|phpinfo\.php)\b", re.I),
]


def _decode_variants(text: str) -> List[str]:
    once = unquote_plus(text)
    twice = unquote_plus(once)
    variants = [text]
    if once != text:
        variants.append(once)
    if twice not in variants:
        variants.append(twice)
    return variants


def heuristic_classify(text: str) -> Optional[Tuple[str, float, str]]:
    """Evaluate offline deterministic rules for XSS, COMMAND_INJECTION, SQLI, and PATH_TRAVERSAL."""
    variants = _decode_variants(text)
    for variant in variants:
        for pat in _XSS_PATTERNS:
            if pat.search(variant):
                return "XSS", 0.98, "offline_heuristic:xss"
        for pat in _CMDI_PATTERNS:
            if pat.search(variant):
                return "COMMAND_INJECTION", 0.98, "offline_heuristic:cmdi"
        for pat in _SQLI_PATTERNS:
            if pat.search(variant):
                return "SQL_INJECTION", 0.97, "offline_heuristic:sqli"
        for pat in _TRAVERSAL_PATTERNS:
            if pat.search(variant):
                return "PATH_TRAVERSAL", 0.97, "offline_heuristic:traversal"
    return None


def tokenize(text: str) -> List[str]:
    norm_text = re.sub(r"burst_attempt=\d+", "burst_attempt", unquote_plus(text).lower())
    return TOKEN_RE.findall(norm_text)


class AttackMLClassifier:
    """TF-IDF + Multinomial Naive Bayes classifier with real Accuracy, Precision, Recall & F1."""

    def __init__(self) -> None:
        self.classes: List[str] = []
        self.class_log_priors: Dict[str, float] = {}
        self.feature_log_probs: Dict[str, Dict[str, float]] = {}
        self.default_log_probs: Dict[str, float] = {}
        self.idf: Dict[str, float] = {}
        self.accuracy: float = 0.0
        self.precision: float = 0.0
        self.recall: float = 0.0
        self.f1_score: float = 0.0
        self.per_class: Dict[str, Dict[str, float]] = {}
        self.sample_count: int = 0
        self.trained_at: str = ""

    def train(self) -> Dict[str, object]:
        sync_seed_samples()
        rows = load_dataset()
        self.sample_count = len(rows)
        rng = random.Random(42)
        by_class: Dict[str, List[Tuple[str, str]]] = defaultdict(list)
        for r in rows:
            by_class[r[1]].append(r)

        train_set: List[Tuple[str, str]] = []
        test_set: List[Tuple[str, str]] = []
        for cls, items in by_class.items():
            rng.shuffle(items)
            cut = max(1, int(len(items) * 0.8))
            train_set.extend(items[:cut])
            test_set.extend(items[cut:] or items[:1])

        self._fit(train_set)

        tp: Counter = Counter()
        fp: Counter = Counter()
        fn: Counter = Counter()
        correct = 0

        for x, y_true in test_set:
            y_pred, _, _ = self._predict_ml(x)
            if y_pred == y_true:
                correct += 1
                tp[y_true] += 1
            else:
                fp[y_pred] += 1
                fn[y_true] += 1

        self.accuracy = round((correct / len(test_set)) * 100.0, 2)
        all_cls = sorted(set(y for _, y in test_set) | set(self.classes))
        precs, recs, f1s = [], [], []
        self.per_class = {}
        for c in all_cls:
            p = tp[c] / (tp[c] + fp[c]) if (tp[c] + fp[c]) > 0 else 0.0
            r = tp[c] / (tp[c] + fn[c]) if (tp[c] + fn[c]) > 0 else 0.0
            f1 = (2 * p * r / (p + r)) if (p + r) > 0 else 0.0
            precs.append(p)
            recs.append(r)
            f1s.append(f1)
            self.per_class[c] = {
                "precision": round(p * 100, 1),
                "recall": round(r * 100, 1),
                "f1": round(f1 * 100, 1),
            }

        self.precision = round((sum(precs) / max(1, len(precs))) * 100.0, 2)
        self.recall = round((sum(recs) / max(1, len(recs))) * 100.0, 2)
        self.f1_score = round((sum(f1s) / max(1, len(f1s))) * 100.0, 2)

        # Final fit on full dataset
        self._fit(rows)
        self.trained_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        self.save()
        return self.metadata()

    def _fit(self, data: List[Tuple[str, str]]) -> None:
        doc_freq: Counter = Counter()
        tokenized = []
        for text, label in data:
            toks = tokenize(text)
            tokenized.append((toks, label))
            for t in set(toks):
                doc_freq[t] += 1

        n_docs = len(data)
        self.idf = {t: math.log((1 + n_docs) / (1 + df)) + 1.0 for t, df in doc_freq.items()}
        vocab_size = max(1, len(self.idf))

        class_counts: Counter = Counter(label for _, label in data)
        self.classes = sorted(class_counts.keys())
        self.class_log_priors = {c: math.log(class_counts[c] / n_docs) for c in self.classes}

        tfidf_sums: Dict[str, Dict[str, float]] = defaultdict(lambda: defaultdict(float))
        class_totals: Dict[str, float] = defaultdict(float)

        for toks, label in tokenized:
            tf = Counter(toks)
            vec = {t: count * self.idf.get(t, 1.0) for t, count in tf.items()}
            norm = math.sqrt(sum(v * v for v in vec.values())) or 1.0
            for t, w in vec.items():
                nw = w / norm
                tfidf_sums[label][t] += nw
                class_totals[label] += nw

        # Store L2-normalized class centroids for cosine similarity scoring
        self.feature_log_probs = {}
        self.default_log_probs = {}
        for c in self.classes:
            c_norm = math.sqrt(sum(v * v for v in tfidf_sums[c].values())) or 1.0
            self.feature_log_probs[c] = {t: v / c_norm for t, v in tfidf_sums[c].items()}
            self.default_log_probs[c] = 0.0

    def _predict_ml(self, text: str) -> Tuple[str, float, Dict[str, float]]:
        toks = tokenize(text)
        tf = Counter(toks)
        vec = {t: count * self.idf.get(t, 1.0) for t, count in tf.items()}
        norm = math.sqrt(sum(v * v for v in vec.values())) or 1.0
        scores: Dict[str, float] = {}
        for c in self.classes:
            centroid = self.feature_log_probs[c]
            cos = sum((w / norm) * centroid.get(t, 0.0) for t, w in vec.items())
            scores[c] = cos * 20.0  # temperature scaling for calibrated confidence

        max_s = max(scores.values())
        exp_scores = {c: math.exp(v - max_s) for c, v in scores.items()}
        total = sum(exp_scores.values())
        probs = {c: round(v / total, 4) for c, v in exp_scores.items()}
        best_class = max(probs, key=lambda k: probs[k])
        return best_class, probs[best_class], probs

    def predict_with_source(self, text: str) -> Tuple[str, float, Dict[str, float], str]:
        if not self.classes:
            self.load_or_train()

        heuristic = heuristic_classify(text)
        ml_label, ml_conf, probs = self._predict_ml(text)
        if heuristic is not None:
            h_label, h_conf, h_src = heuristic
            # Blend probability distribution while preserving offline rule certainty
            boosted = {c: round(probs.get(c, 0.0) * 0.15, 4) for c in self.classes}
            boosted[h_label] = h_conf
            return h_label, h_conf, boosted, h_src

        return ml_label, ml_conf, probs, "ml_classifier"

    def predict(self, text: str) -> Tuple[str, float, Dict[str, float]]:
        label, conf, probs, _ = self.predict_with_source(text)
        return label, conf, probs

    def import_csv_text(self, csv_text: str) -> int:
        reader = csv.DictReader(io.StringIO(csv_text))
        added = 0
        with DATASET_PATH.open("a", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)
            for row in reader:
                p = (row.get("payload") or "").strip()
                l = (row.get("label") or "").strip().upper()
                if p and l:
                    writer.writerow([p, l])
                    added += 1
        return added

    def save(self) -> None:
        MODEL_PATH.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "classes": self.classes,
            "class_log_priors": self.class_log_priors,
            "feature_log_probs": self.feature_log_probs,
            "default_log_probs": self.default_log_probs,
            "idf": self.idf,
            "accuracy": self.accuracy,
            "precision": self.precision,
            "recall": self.recall,
            "f1_score": self.f1_score,
            "per_class": self.per_class,
            "sample_count": self.sample_count,
            "trained_at": self.trained_at,
        }
        MODEL_PATH.write_text(json.dumps(payload), encoding="utf-8")

    def load_or_train(self) -> None:
        if MODEL_PATH.exists():
            data = json.loads(MODEL_PATH.read_text(encoding="utf-8"))
            classes = data.get("classes", [])
            if "XSS" not in classes or "COMMAND_INJECTION" not in classes:
                self.train()
                return
            self.classes = classes
            self.class_log_priors = data["class_log_priors"]
            self.feature_log_probs = data["feature_log_probs"]
            self.default_log_probs = data["default_log_probs"]
            self.idf = data["idf"]
            self.accuracy = data.get("accuracy", 0.0)
            self.precision = data.get("precision", 0.0)
            self.recall = data.get("recall", 0.0)
            self.f1_score = data.get("f1_score", 0.0)
            self.per_class = data.get("per_class", {})
            self.sample_count = data.get("sample_count", 0)
            self.trained_at = data.get("trained_at", "")
        else:
            self.train()

    def metadata(self) -> Dict[str, object]:
        return {
            "classes": self.classes,
            "accuracy": self.accuracy,
            "precision": self.precision,
            "recall": self.recall,
            "f1_score": self.f1_score,
            "per_class": self.per_class,
            "sample_count": self.sample_count,
            "vocab_size": len(self.idf),
            "trained_at": self.trained_at,
        }


classifier = AttackMLClassifier()
