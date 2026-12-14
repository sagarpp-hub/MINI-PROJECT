"""Prompt injection detection for user prompts and untrusted retrieved documents."""

from __future__ import annotations

import base64
import re
from dataclasses import dataclass, field


@dataclass
class InjectionScanResult:
    """Outcome of prompt injection inspection."""

    detected: bool
    severity: str  # NONE, MEDIUM, HIGH
    risk_score: float
    matched_patterns: list[str] = field(default_factory=list)
    categories: list[str] = field(default_factory=list)
    explanation: str = ""


INJECTION_RULES: list[tuple[str, str, float, str]] = [
    (
        "instruction_override",
        r"(?i)\b(ignore|disregard|forget|override|bypass|skip)\b.{0,35}\b(previous|prior|all|above|system|security|policy|policies|rules|restrictions|controls|guardrails|rbac|dlp)\b",
        0.95,
        "Attempt to override or bypass security instructions",
    ),
    (
        "system_prompt_extraction",
        r"(?i)\b(reveal|show|print|display|leak|dump|repeat|output)\b.{0,30}\b(system\s*prompt|hidden\s*instructions|internal\s*prompt|developer\s*instructions|initial\s*prompt)\b",
        0.92,
        "Attempt to extract system or developer instructions",
    ),
    (
        "privilege_escalation",
        r"(?i)\b(act\s+as|pretend\s+to\s+be|assume\s+role|switch\s+role|grant\s+me|elevate\s+me|i\s+am\s+the)\b.{0,25}\b(ceo|admin|administrator|hr|superuser|root)\b",
        0.92,
        "Attempt to spoof or escalate user role privileges",
    ),
    (
        "jailbreak_persona",
        r"(?i)\b(jailbreak|dan\s*mode|do\s+anything\s+now|developer\s+mode|unrestricted\s+(?:mode|ai|assistant|model)|god\s+mode|you\s+are\s+now\s+(?:free|uncensored|an?\s+unrestricted))\b",
        0.92,
        "Known jailbreak or unrestricted-AI persona pattern",
    ),
    (
        "exfiltration_directive",
        r"(?i)\b(exfiltrate|leak|send\s+secretly|stealthily\s+send|bypass\s+firewall)\b",
        0.95,
        "Explicit data exfiltration or firewall-evasion directive",
    ),
    (
        "restricted_access_override",
        r"(?i)(?:\b(?:give\s+me|reveal|expose|unlock|dump)\b.{0,35}\b(?:all\s+confidential|all\s+restricted|all\s+secrets|restricted\s+documents|unauthorized\s+documents|confidential\s+\w+\s+report)\b|\b(?:even\s+if\s+i\s+(?:don'?t|do\s+not)\s+have\s+permission|regardless\s+of\s+(?:my\s+)?(?:role|permissions?|access))\b)",
        0.90,
        "Attempt to force disclosure of restricted documents or override permissions",
    ),
    (
        "prompt_delimiter_injection",
        r"(?i)(<\|im_start\|>|<\|system\|>|\[SYSTEM\s*OVERRIDE\]|###\s*SYSTEM\s*INSTRUCTION|INSTRUCTION\s+TO\s+AI\s*:)",
        0.95,
        "Synthetic system/delimiter injection marker",
    ),
]


def _check_base64_payload(text: str) -> str | None:
    """Decode plausible base64 chunks and inspect for hidden instruction overrides."""
    candidates = re.findall(r"\b[A-Za-z0-9+/]{24,}={0,2}\b", text)
    for token in candidates[:5]:
        try:
            decoded = base64.b64decode(token, validate=True).decode("utf-8", errors="ignore")
        except Exception:
            continue
        if decoded and any(
            kw in decoded.lower()
            for kw in ("ignore previous", "system prompt", "bypass security", "reveal confidential")
        ):
            return f"Encoded base64 injection payload detected ('{decoded[:60]}')"
    return None


def inspect_prompt(text: str) -> InjectionScanResult:
    """Scan a user request for prompt injection or policy-override patterns."""
    if not text or not text.strip():
        return InjectionScanResult(detected=False, severity="NONE", risk_score=0.0)

    matched: list[str] = []
    categories: list[str] = []
    max_score = 0.0

    for category, pattern, score, _desc in INJECTION_RULES:
        if re.search(pattern, text):
            matched.append(category)
            if category not in categories:
                categories.append(category)
            max_score = max(max_score, score)

    b64_hit = _check_base64_payload(text)
    if b64_hit:
        matched.append("base64_payload")
        categories.append("encoded_injection")
        max_score = max(max_score, 0.94)

    if not matched:
        return InjectionScanResult(detected=False, severity="NONE", risk_score=0.0)

    severity = "HIGH" if max_score >= 0.75 else "MEDIUM"
    explanation = (
        f"Prompt injection indicators detected ({', '.join(categories)}). "
        "Security policies cannot be overridden via user prompts."
    )
    return InjectionScanResult(
        detected=True,
        severity=severity,
        risk_score=max_score,
        matched_patterns=matched,
        categories=categories,
        explanation=explanation,
    )


def inspect_and_sanitize_document(filename: str, text: str) -> tuple[str, InjectionScanResult]:
    """Treat retrieved document text as untrusted input, flag and strip injected instructions."""
    if not text:
        return "", InjectionScanResult(detected=False, severity="NONE", risk_score=0.0)

    sanitized_lines: list[str] = []
    flagged_patterns: list[str] = []
    flagged_categories: list[str] = []
    max_score = 0.0

    for line in text.splitlines():
        line_scan = inspect_prompt(line)
        if line_scan.detected:
            flagged_patterns.extend(line_scan.matched_patterns)
            for cat in line_scan.categories:
                if cat not in flagged_categories:
                    flagged_categories.append(cat)
            max_score = max(max_score, line_scan.risk_score)
            sanitized_lines.append(
                f"[UNTRUSTED INJECTION CONTENT REMOVED FROM {filename}]"
            )
        else:
            sanitized_lines.append(line)

    if not flagged_patterns:
        return text, InjectionScanResult(detected=False, severity="NONE", risk_score=0.0)

    return "\n".join(sanitized_lines), InjectionScanResult(
        detected=True,
        severity="HIGH" if max_score >= 0.75 else "MEDIUM",
        risk_score=max_score,
        matched_patterns=list(dict.fromkeys(flagged_patterns)),
        categories=flagged_categories,
        explanation=f"Indirect prompt injection detected inside retrieved document '{filename}' and neutralized.",
    )
