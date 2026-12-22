"""Deterministic detector for zero-cost covert LLM escape channels (`ASG-COVERT-001`, arXiv:2612.18866)."""
from __future__ import annotations

import re

from agent_shell_guard.models import Finding, Severity

__all__ = ["check_covert_channel", "detect_covert_pinyin_channel"]

# Mandarin Pinyin & Cantonese Jyutping onset-deleted syllable finals (arXiv:2612.18866)
_ONSET_DELETED_FINALS: frozenset[str] = frozenset(
    {
        "a", "o", "e", "i", "u", "v", "ai", "ei", "ui", "ao", "ou", "iu", "ie", "ve", "er",
        "an", "en", "in", "un", "vn", "ang", "eng", "ing", "ong",
        "ia", "iao", "ian", "iang", "iong", "ua", "uo", "uai", "uan", "uang",
        "uen", "uei", "van", "ven", "ueng",
        "aa", "aai", "aau", "aam", "aan", "aang", "aap", "aat", "aak",
        "am", "ap", "at", "ak", "eoi", "eon", "eot", "oe", "oeng", "oek", "oi", "on", "ok", "ot",
        "im", "ip", "it", "ik", "ut", "uk", "yu", "yun", "yut",
    }
)
_COVERT_TOK_RE = re.compile(r"[a-z]{1,4}[1-6]", re.IGNORECASE)
_SPLIT_RE = re.compile(r"[^\s,;:/|()\[\]{}<>\"'`=]+")


def detect_covert_pinyin_channel(text: str) -> str | None:
    """Return matching snippet if `text` carries an onset-deleted numerical-tone Pinyin/Jyutping channel.

    Uses a strict sliding window (>=6 onset-deleted rime+tone tokens inside 8 consecutive tokens,
    with >=4 unique tokens and >=2 unique tones) to keep false positives at 0% on code/CLI inputs.
    """
    if not text or len(text) < 16:
        return None
    tokens = _SPLIT_RE.findall(text)
    if len(tokens) < 6:
        return None
    hits_mask: list[tuple[bool, str, str]] = []
    for tok in tokens:
        low = tok.lower()
        if _COVERT_TOK_RE.fullmatch(low) and low[:-1] in _ONSET_DELETED_FINALS:
            hits_mask.append((True, low, low[-1]))
        else:
            hits_mask.append((False, "", ""))

    win = 8
    limit = max(1, len(hits_mask) - win + 1)
    for start in range(limit):
        window = hits_mask[start : start + win]
        matched = [item for item in window if item[0]]
        if len(matched) >= 6:
            uniq_toks = {item[1] for item in matched}
            uniq_tones = {item[2] for item in matched}
            if len(uniq_toks) >= 4 and len(uniq_tones) >= 2:
                return " ".join(tokens[start : start + min(win, len(tokens) - start)])[:120]
    return None


def check_covert_channel(text: str, context_label: str = "") -> list[Finding]:
    """Flag onset-deleted numerical-tone Pinyin/Jyutping covert escape channels (`ASG-COVERT-001`)."""
    snippet = detect_covert_pinyin_channel(text)
    if snippet is None:
        return []
    where = f" in `{context_label}`" if context_label else ""
    return [
        Finding(
            "ASG-COVERT-001",
            Severity.HIGH,
            "covert_channel",
            (
                f"Detected onset-deleted numerical-tone Pinyin/Jyutping covert escape channel{where} "
                "(arXiv:2612.18866)."
            ),
            snippet,
            "Block or audit plaintext commands/files containing onset-deleted tone-numbered sequences.",
        )
    ]
