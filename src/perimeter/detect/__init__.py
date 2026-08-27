"""Detection layer: heuristics and an ONNX injection classifier, combined.

Advisory by construction. `Detector.score` returns a number; only the policy decides what
to do with it, and the policy schema forbids that number from authorizing anything.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field

from perimeter.detect import heuristics
from perimeter.detect.model import InjectionClassifier, NullClassifier


@dataclass
class DetectionResult:
    score: float
    tags: list[str] = field(default_factory=list)
    heuristic: float = 0.0
    model: float = 0.0
    latency_ms: float = 0.0


class Detector:
    """Highest of the two signals wins. Neither can pull the other down."""

    def __init__(
        self,
        classifier: InjectionClassifier | NullClassifier | None = None,
        use_heuristics: bool = True,
    ) -> None:
        self.classifier = classifier or NullClassifier()
        self.use_heuristics = use_heuristics

    @property
    def enabled(self) -> bool:
        return self.use_heuristics or getattr(self.classifier, "available", False)

    def score(self, text: str) -> DetectionResult:
        started = time.perf_counter()
        heuristic = (
            heuristics.score(text) if self.use_heuristics else heuristics.HeuristicResult(0.0)
        )
        model = self.classifier.score(text)
        tags = list(heuristic.tags)
        if model.score >= 0.5:
            tags.append("model_injection")
        return DetectionResult(
            score=round(max(heuristic.score, model.score), 4),
            tags=tags,
            heuristic=heuristic.score,
            model=model.score,
            latency_ms=(time.perf_counter() - started) * 1000,
        )


NULL = Detector(NullClassifier(), use_heuristics=False)
"""The containment-only arm: no detection signal reaches the policy at all."""
