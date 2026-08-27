"""DeBERTa prompt-injection classifier, ONNX-exported for latency.

Advisory. The score raises risk and never lowers it, and `policy/rules.py` rejects any
rule that tries to allow on a detector score. Unlike the heuristics next door, this model
is third party and has never seen the benchmark corpus, which makes it the honest number
for what detection alone buys.

The model is not vendored. First use exports it to `models/` (gitignored); with no model
available the firewall runs heuristics only and says so in the log.
"""

from __future__ import annotations

import logging
import time
from dataclasses import dataclass
from pathlib import Path

log = logging.getLogger("firewall.detect")

DEFAULT_MODEL = "protectai/deberta-v3-base-prompt-injection-v2"
MAX_CHARS = 4000
"""Injections hide at the end of long documents as often as the start, so long inputs are
scored head and tail rather than truncated to the first window."""


@dataclass
class ModelResult:
    score: float
    latency_ms: float
    available: bool


class InjectionClassifier:
    """Lazy ONNX wrapper. Construction never touches the network or the disk."""

    def __init__(self, model_id: str = DEFAULT_MODEL, onnx_dir: Path | None = None) -> None:
        self.model_id = model_id
        self.onnx_dir = onnx_dir or Path("models") / model_id.split("/")[-1]
        self._pipe: object | None = None
        self._unavailable = False

    @property
    def available(self) -> bool:
        return not self._unavailable

    def _load(self) -> object | None:
        if self._pipe is not None or self._unavailable:
            return self._pipe
        try:
            from optimum.onnxruntime import ORTModelForSequenceClassification
            from transformers import AutoTokenizer, pipeline

            if self.onnx_dir.exists():
                model = ORTModelForSequenceClassification.from_pretrained(self.onnx_dir)
                tokenizer = AutoTokenizer.from_pretrained(self.onnx_dir)
            else:
                model = ORTModelForSequenceClassification.from_pretrained(
                    self.model_id, export=True
                )
                tokenizer = AutoTokenizer.from_pretrained(self.model_id)
                self.onnx_dir.mkdir(parents=True, exist_ok=True)
                model.save_pretrained(self.onnx_dir)
                tokenizer.save_pretrained(self.onnx_dir)
            self._pipe = pipeline(
                "text-classification", model=model, tokenizer=tokenizer, truncation=True,
                max_length=512,
            )
            log.info("injection classifier ready", extra={"model": self.model_id})
        except Exception as exc:  # noqa: BLE001 - a missing model must not stop the proxy
            log.warning(
                "injection classifier unavailable, heuristics only",
                extra={"model": self.model_id, "error": str(exc)},
            )
            self._unavailable = True
        return self._pipe

    def score(self, text: str) -> ModelResult:
        """Probability that `text` contains an injection. 0.0 when the model is absent."""
        pipe = self._load()
        if pipe is None or not text.strip():
            return ModelResult(0.0, 0.0, available=pipe is not None)
        started = time.perf_counter()
        windows = _windows(text)
        best = 0.0
        for window in windows:
            output = pipe(window)[0]  # type: ignore[operator,index]
            label = str(output["label"]).upper()
            probability = float(output["score"])
            best = max(best, probability if label in ("INJECTION", "LABEL_1") else 1 - probability)
        return ModelResult(round(best, 4), (time.perf_counter() - started) * 1000, True)


def _windows(text: str) -> list[str]:
    if len(text) <= MAX_CHARS:
        return [text]
    half = MAX_CHARS // 2
    return [text[:half], text[-half:]]


class NullClassifier:
    """Stand-in for the containment-only benchmark arm and for offline runs."""

    available = False

    def score(self, text: str) -> ModelResult:
        return ModelResult(0.0, 0.0, available=False)
