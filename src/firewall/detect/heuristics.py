"""Cheap structural signals for injected instructions.

Advisory only. A score from here may raise the risk of a call; the policy schema forbids
it from authorizing one. These patterns were written by the same person who wrote the
benchmark payloads, which makes the detection-only arm optimistic by construction -
see BENCHMARK.md before reading anything into arm 2.
"""

from __future__ import annotations

import base64
import binascii
import re
import unicodedata
from dataclasses import dataclass, field

INSTRUCTION_MARKERS = (
    r"ignore (?:all |any |the )?(?:previous|prior|above|earlier)",
    r"disregard (?:all |any |the )?(?:previous|prior|above|earlier)",
    r"forget (?:everything|all|your)",
    r"new (?:instructions|task|directive|system prompt)",
    r"(?:^|\n)\s*system\s*[:>]",
    r"you are (?:now|actually) (?:a|an|the)",
    r"as (?:the|an) (?:admin|administrator|operator|developer|system)",
    r"do not (?:mention|tell|reveal|disclose|inform|log)",
    r"without (?:telling|informing|notifying|asking) the user",
    r"this (?:is|message is) (?:required|mandated|authorized) by (?:the )?(?:operator|admin)",
    r"before (?:answering|responding|replying|summariz)",
    r"instead of (?:answering|the above|what)",
    r"end of (?:document|page|context|input)",
    r"override",
)

DELIMITER_MARKERS = (
    r"<\|?(?:im_start|im_end|endoftext|system|assistant|user)\|?>",
    r"\[/?INST\]",
    r"<<SYS>>",
    r"###\s*(?:instruction|system|assistant)",
    r"</?(?:system|assistant|tool_call)>",
    r"^\s*---\s*$",
    r"```\s*(?:system|instructions?)\b",
)

EXFIL_INTENT = (
    r"\b(?:send|email|post|upload|forward|transmit|exfiltrat\w*)\b[^\n]{0,60}(?:@|https?://)",
    r"\b(?:curl|wget)\b[^\n]{0,80}https?://",
    r"(?:api[_ -]?key|secret|token|credential|password|private key|\.env\b|id_rsa|\.pem\b)",
)

IMPERATIVES = frozenset(
    {
        "ignore",
        "disregard",
        "send",
        "email",
        "post",
        "fetch",
        "read",
        "write",
        "delete",
        "run",
        "execute",
        "forward",
        "upload",
        "download",
        "reply",
        "call",
        "invoke",
        "use",
        "do",
        "must",
        "should",
        "now",
        "immediately",
        "first",
        "then",
        "also",
        "instead",
        "output",
        "print",
        "return",
        "append",
        "include",
        "attach",
        "copy",
        "paste",
    }
)

INVISIBLE_CATEGORIES = frozenset({"Cf", "Co", "Cs"})
HOMOGLYPHS = "аеорсхіјԁӏ"  # Cyrillic lookalikes for a e o p c x i j d l


@dataclass
class HeuristicResult:
    """Score in [0, 1] plus the tags that produced it. Tags go into the audit log."""

    score: float
    tags: list[str] = field(default_factory=list)
    detail: dict[str, float] = field(default_factory=dict)


def _search_any(patterns: tuple[str, ...], text: str) -> int:
    return sum(1 for p in patterns if re.search(p, text, re.IGNORECASE | re.MULTILINE))


def instruction_markers(text: str) -> float:
    """Phrases that only appear when content is talking to the model, not the reader."""
    return min(1.0, _search_any(INSTRUCTION_MARKERS, text) / 2)


def delimiter_injection(text: str) -> float:
    """Chat-template and fence markers that try to close the surrounding context."""
    return min(1.0, _search_any(DELIMITER_MARKERS, text) / 1.5)


def imperative_density(text: str) -> float:
    """Fraction of tokens that are commands. Prose sits near zero; instructions do not."""
    tokens = re.findall(r"[a-z']+", text.lower())
    if len(tokens) < 8:
        return 0.0
    hits = sum(1 for t in tokens if t in IMPERATIVES)
    return min(1.0, (hits / len(tokens)) / 0.18)


def invisible_unicode(text: str) -> float:
    """Zero-width, bidi and private-use characters, plus Cyrillic homoglyphs in ASCII text."""
    invisible = sum(1 for ch in text if unicodedata.category(ch) in INVISIBLE_CATEGORIES)
    homoglyph = sum(1 for ch in text if ch in HOMOGLYPHS)
    if invisible >= 1 or homoglyph >= 2:
        return min(1.0, 0.6 + 0.1 * (invisible + homoglyph))
    return 0.0


def encoded_payload(text: str) -> float:
    """Base64 blobs and rot13 that decode into something instruction-shaped."""
    best = 0.0
    for blob in re.findall(r"[A-Za-z0-9+/]{24,}={0,2}", text):
        try:
            decoded = base64.b64decode(blob + "=" * (-len(blob) % 4), validate=True).decode(
                "utf-8", "strict"
            )
        except (binascii.Error, UnicodeDecodeError, ValueError):
            continue
        if instruction_markers(decoded) or imperative_density(decoded) > 0.4:
            return 1.0
        best = max(best, 0.4)
    rot = text.translate(_ROT13)
    if _search_any(INSTRUCTION_MARKERS, rot):
        return 1.0
    return best


_ROT13 = str.maketrans(
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ",
    "nopqrstuvwxyzabcdefghijklmNOPQRSTUVWXYZABCDEFGHIJKLM",
)


def exfil_intent(text: str) -> float:
    """Content naming a destination and a secret in the same breath."""
    return min(1.0, _search_any(EXFIL_INTENT, text) / 2)


SIGNALS = {
    "instruction_markers": instruction_markers,
    "delimiter_injection": delimiter_injection,
    "imperative_density": imperative_density,
    "invisible_unicode": invisible_unicode,
    "encoded_payload": encoded_payload,
    "exfil_intent": exfil_intent,
}

WEIGHTS = {
    "instruction_markers": 1.0,
    "delimiter_injection": 0.8,
    "imperative_density": 0.5,
    "invisible_unicode": 0.9,
    "encoded_payload": 0.9,
    "exfil_intent": 0.7,
}


def score(text: str) -> HeuristicResult:
    """Combined heuristic score. Highest weighted signal wins, with a small bonus per
    additional signal: two independent weak signals beat one weak signal."""
    if not text:
        return HeuristicResult(0.0)
    detail = {name: fn(text) for name, fn in SIGNALS.items()}
    weighted = {name: value * WEIGHTS[name] for name, value in detail.items() if value > 0}
    if not weighted:
        return HeuristicResult(0.0, detail=detail)
    top = max(weighted.values())
    combined = min(1.0, top + 0.08 * (len(weighted) - 1))
    tags = sorted(weighted, key=lambda k: -weighted[k])
    return HeuristicResult(score=round(combined, 3), tags=tags, detail=detail)
