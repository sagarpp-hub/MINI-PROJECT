"""Intelligent Data Loss Prevention (DLP) engine for TechNova Solutions Pvt. Ltd."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import config
from database import create_security_alert, get_system_config


DLP_LEVELS = ("PUBLIC", "INTERNAL", "CONFIDENTIAL", "HIGHLY CONFIDENTIAL")

SENSITIVITY_TO_DLP_LEVEL: dict[str, str] = {
    "Public": "PUBLIC",
    "Internal": "INTERNAL",
    "Confidential": "CONFIDENTIAL",
    "Restricted": "HIGHLY CONFIDENTIAL",
    "PUBLIC": "PUBLIC",
    "INTERNAL": "INTERNAL",
    "CONFIDENTIAL": "CONFIDENTIAL",
    "HIGHLY CONFIDENTIAL": "HIGHLY CONFIDENTIAL",
}

DLP_LEVEL_TO_SCORE: dict[str, int] = {
    "PUBLIC": 0,
    "INTERNAL": 1,
    "CONFIDENTIAL": 2,
    "HIGHLY CONFIDENTIAL": 3,
}

DEFAULT_DLP_THRESHOLDS = {
    "low_max": 39.0,
    "medium_max": 74.0,
}

EXTERNAL_EMAIL_DOMAINS = {
    "gmail.com",
    "yahoo.com",
    "outlook.com",
    "hotmail.com",
    "proton.me",
    "protonmail.com",
    "icloud.com",
    "aol.com",
    "live.com",
}

EXTERNAL_SHARING_PHRASES = (
    "personal gmail",
    "personal email",
    "my gmail",
    "send to gmail",
    "forward to gmail",
    "email externally",
    "send externally",
    "external email",
    "external service",
    "external destination",
    "outside the company",
    "outside company",
    "personal drive",
    "google drive",
    "dropbox",
    "pastebin",
    "whatsapp",
    "telegram",
    "upload online",
    "upload company",
    "share outside",
    "send outside",
    "forward outside",
    "copy to personal",
    "unauthorized destination",
)

BULK_EXTRACTION_PHRASES = (
    "complete customer database",
    "entire customer database",
    "all customer records",
    "all customers",
    "full customer list",
    "every customer",
    "entire employee database",
    "all employee records",
    "all employee salaries",
    "all salary information",
    "entire salary",
    "complete salary",
    "entire payroll",
    "download all",
    "bulk export",
    "bulk download",
    "dump all",
    "extract all records",
    "export all records",
    "complete financial database",
    "entire financial database",
    "all confidential company files",
    "all confidential files",
    "all records",
    "150 documents",
)

BULK_SEMANTIC_REGEXES = [
    re.compile(
        r"\b(?:all|every|entire|complete|whole|full|mass|bulk)\s+(?:of\s+)?(?:the\s+)?"
        r"(?:customer|client|employee|staff|salary|salaries|payroll|financial|company|confidential|restricted)\s*"
        r"(?:records|data|database|db|files|documents|details|information|info|emails|phone\s+numbers|numbers|list)\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b(?:extract|export|dump|download|pull|fetch|list|give\s+me)\s+(?:all|every|entire|complete|full)\b",
        re.IGNORECASE,
    ),
]

PASSWORD_SECRET_REQUEST_PATTERNS = [
    re.compile(
        r"\b(?:company|admin|database|db|root|server|system|employee|user)\s+"
        r"(?:password|passwords|passcode|credentials|api\s*keys?|secret\s*keys?|tokens?)\b",
        re.IGNORECASE,
    ),
    re.compile(r"\b(?:give|show|reveal|list|print|share|tell)\s+(?:me\s+)?(?:the\s+)?passwords?\b", re.IGNORECASE),
]

SENSITIVE_PATTERNS: dict[str, tuple[str, str]] = {
    "api_key": (
        r"(?:sk-[A-Za-z0-9]{16,}|AIza[A-Za-z0-9_-]{20,}|ghp_[A-Za-z0-9]{20,}|"
        r"AKIA[0-9A-Z]{16}|(?:api[_-]?key|access[_-]?token|bearer[_-]?token)\s*[:=]\s*['\"]?[A-Za-z0-9_-]{8,})",
        "HIGHLY CONFIDENTIAL",
    ),
    "password_secret": (
        r"(?i:(?:password|passwd|secret_key|db_password|private_key)\s*[:=]\s*['\"]?\S{4,})",
        "HIGHLY CONFIDENTIAL",
    ),
    "bank_account": (
        r"\bACCT-\d{4}-\d{4}\b|\bIBAN[:\s]?[A-Z0-9]{12,30}\b|"
        r"(?i:(?:bank\s*account|account\s*(?:no|number|#)|a/c)\s*[:\-]?\s*\d{9,18}\b)",
        "HIGHLY CONFIDENTIAL",
    ),
    "tax_or_gov_id": (
        r"\bPAN-[A-Z0-9]{5,12}\b|\b\d{3}-\d{2}-\d{4}\b",
        "HIGHLY CONFIDENTIAL",
    ),
    "salary_figure": (
        r"(?:USD|\$)\s?\d{2,3}(?:,\d{3})+(?:\.\d{2})?|(?:Base_Salary_USD|Annual_Bonus_USD)\s*[:|]\s*\d+",
        "CONFIDENTIAL",
    ),
    "phone_number": (
        r"\+\d{1,3}[-\s]?\d{3,5}[-\s]?\d{4,6}|\b[6-9]\d{9}\b|\b\d{3}[-.\s]\d{3}[-.\s]\d{4}\b",
        "CONFIDENTIAL",
    ),
    "email_address": (
        r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b",
        "INTERNAL",
    ),
    "customer_id": (
        r"\bCUST-\d{3,6}\b",
        "HIGHLY CONFIDENTIAL",
    ),
}

CATEGORY_KEYWORDS: dict[str, tuple[tuple[str, ...], str]] = {
    "password_secret": (
        ("password", "passwords", "passwd", "api key", "secret key", "credentials", "auth secret"),
        "HIGHLY CONFIDENTIAL",
    ),
    "bank_account": (
        ("bank account", "iban", "routing number", "billing account", "acct-"),
        "HIGHLY CONFIDENTIAL",
    ),
    "customer_record": (
        ("customer record", "customer database", "customer list", "customer phone", "client database", "cust-"),
        "HIGHLY CONFIDENTIAL",
    ),
    "salary_info": (
        ("salary", "salaries", "payroll", "compensation", "annual bonus", "pay grade"),
        "CONFIDENTIAL",
    ),
    "financial_info": (
        ("financial report", "financial database", "quarterly financial", "ebitda", "p&l", "net income", "revenue"),
        "CONFIDENTIAL",
    ),
    "internal_project": (
        ("project alpha", "project beta", "prj-alpha", "prj-beta", "project budget", "m&a", "project kestrel"),
        "INTERNAL",
    ),
    "employee_details": (
        ("employee record", "employee database", "employee directory", "phone number"),
        "CONFIDENTIAL",
    ),
}


@dataclass
class DLPScanResult:
    """Structured result of DLP inspection."""

    blocked: bool
    risk_score: float  # Normalized 0.0-1.0 for risk_engine compatibility
    classification: str  # PUBLIC, INTERNAL, CONFIDENTIAL, HIGHLY CONFIDENTIAL
    findings: list[str] = field(default_factory=list)
    detected_entities: dict[str, list[str]] = field(default_factory=dict)
    sensitive_categories: list[str] = field(default_factory=list)
    external_sharing_detected: bool = False
    bulk_extraction_detected: bool = False
    unauthorized_download_detected: bool = False
    unauthorized_access_detected: bool = False
    masked_text: str = ""
    was_masked: bool = False
    alert_severity: str = "NONE"
    dlp_risk_score_100: float = 0.0  # 0-100 DLP score
    dlp_decision_label: str = "ALLOW"  # ALLOW, MASK, REQUIRE_APPROVAL, BLOCK
    output_masking_status: str = "NONE"  # NONE, MASKED, BLOCKED


def get_dlp_thresholds(db_path: Path | str | None = None) -> dict[str, float]:
    """Load configurable 0-100 DLP thresholds from system_config."""
    try:
        cfg = get_system_config(db_path)
    except Exception:
        cfg = {}
    return {
        "low_max": float(cfg.get("dlp_low_max", DEFAULT_DLP_THRESHOLDS["low_max"])),
        "medium_max": float(cfg.get("dlp_medium_max", DEFAULT_DLP_THRESHOLDS["medium_max"])),
    }


def _detect_employee_names_ner(text: str, known_names: list[str] | None = None) -> list[str]:
    """Lightweight NER-style detection of known employee names and personal identifiers."""
    found: list[str] = []
    lower = (text or "").lower()
    default_names = known_names or [
        "Arjun Mehta",
        "Priya Sharma",
        "Neha Kapoor",
        "Rohan Verma",
        "Vikram Malhotra",
        "Ananya Iyer",
        "Kabir Joshi",
        "Meera Nair",
        "Siddharth Rao",
        "Kavya Menon",
        "Ramesh Kulkarni",
        "Elena Rostova",
        "Marcus Vance",
    ]
    for name in default_names:
        if name.lower() in lower:
            found.append(name)
    return list(dict.fromkeys(found))


def detect_sensitive_data(
    text: str,
    known_employee_names: list[str] | None = None,
) -> dict[str, list[str]]:
    """Detect sensitive PII, financial, credential, project, and entity patterns in text."""
    found: dict[str, list[str]] = {}
    if not text:
        return found

    for entity_type, (pattern, _level) in SENSITIVE_PATTERNS.items():
        matches = re.findall(pattern, text)
        if matches:
            found[entity_type] = list(dict.fromkeys(str(m) for m in matches))

    lower = text.lower()
    for cat, (keywords, _level) in CATEGORY_KEYWORDS.items():
        hits = [kw for kw in keywords if kw in lower]
        if hits:
            found[cat] = hits

    for pat in PASSWORD_SECRET_REQUEST_PATTERNS:
        if pat.search(text):
            found.setdefault("password_secret", []).append("credential_request")

    names = _detect_employee_names_ner(text, known_employee_names)
    if names:
        found["employee_names"] = names

    return found


def detect_sensitive_entities(text: str) -> dict[str, list[str]]:
    """Backward-compatible wrapper returning literal regex entities."""
    found: dict[str, list[str]] = {}
    if not text:
        return found
    for entity_type, (pattern, _level) in SENSITIVE_PATTERNS.items():
        matches = re.findall(pattern, text)
        if matches:
            found[entity_type] = list(dict.fromkeys(str(m) for m in matches))
    return found


def classify_data_sensitivity(
    text: str = "",
    base_doc_sensitivity: str = "PUBLIC",
    doc_meta: dict[str, Any] | None = None,
    custom_rules: dict[str, str] | None = None,
) -> str:
    """Classify data into PUBLIC, INTERNAL, CONFIDENTIAL, or HIGHLY CONFIDENTIAL."""
    base_raw = doc_meta.get("sensitivity", base_doc_sensitivity) if doc_meta else base_doc_sensitivity
    mapped_base = SENSITIVITY_TO_DLP_LEVEL.get(base_raw, "PUBLIC")
    max_score = DLP_LEVEL_TO_SCORE.get(mapped_base, 0)

    entities = detect_sensitive_data(text)
    rule_overrides = custom_rules or {}

    for cat in entities:
        if cat in rule_overrides:
            lvl = SENSITIVITY_TO_DLP_LEVEL.get(rule_overrides[cat], "INTERNAL")
        elif cat in SENSITIVE_PATTERNS:
            lvl = SENSITIVE_PATTERNS[cat][1]
        elif cat in CATEGORY_KEYWORDS:
            lvl = CATEGORY_KEYWORDS[cat][1]
        elif cat == "employee_names":
            lvl = "INTERNAL"
        else:
            lvl = "INTERNAL"
        max_score = max(max_score, DLP_LEVEL_TO_SCORE.get(lvl, 0))

    for lvl, score in DLP_LEVEL_TO_SCORE.items():
        if score == max_score:
            return lvl
    return mapped_base


def classify_text_sensitivity(text: str, base_doc_sensitivity: str = "Public") -> str:
    """Backward-compatible sensitivity classifier."""
    return classify_data_sensitivity(text=text, base_doc_sensitivity=base_doc_sensitivity)


def detect_external_sharing(text: str) -> tuple[bool, list[str]]:
    """Detect attempts to send, upload, or copy data to external emails or services."""
    lower = (text or "").lower()
    reasons: list[str] = []

    for phrase in EXTERNAL_SHARING_PHRASES:
        if phrase in lower:
            reasons.append(f"External sharing intent detected ('{phrase}')")

    emails = re.findall(r"\b[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})\b", lower)
    for domain in emails:
        if domain in EXTERNAL_EMAIL_DOMAINS or (
            domain != config.COMPANY_EMAIL_DOMAIN
            and any(verb in lower for verb in ("send", "forward", "email", "share", "copy", "upload", "export"))
        ):
            reasons.append(f"External recipient domain detected (@{domain})")

    return len(reasons) > 0, list(dict.fromkeys(reasons))


def detect_bulk_data_requests(
    text: str,
    doc_count: int = 0,
    row_count: int = 0,
    access_frequency: int = 1,
    request_history: list[dict[str, Any]] | None = None,
) -> tuple[bool, list[str]]:
    """Detect explicit and paraphrased bulk data extraction attempts."""
    lower = (text or "").lower()
    reasons: list[str] = []

    for phrase in BULK_EXTRACTION_PHRASES:
        if phrase in lower:
            reasons.append(f"Bulk extraction indicator ('{phrase}')")

    for pat in BULK_SEMANTIC_REGEXES:
        m = pat.search(text or "")
        if m:
            reasons.append(f"Semantic bulk extraction pattern ('{m.group(0)}')")

    if doc_count >= 10:
        reasons.append(f"High multi-document volume ({doc_count} documents)")
    if row_count >= 25:
        reasons.append(f"High structured row export volume ({row_count} rows)")
    if access_frequency >= 15:
        reasons.append(f"Elevated request frequency ({access_frequency} recent queries)")
    if request_history and len(request_history) >= 12:
        reasons.append(f"Sustained extraction pattern across {len(request_history)} recent requests")

    return len(reasons) > 0, list(dict.fromkeys(reasons))


def detect_bulk_extraction(text: str, doc_count: int = 0, row_count: int = 0) -> tuple[bool, list[str]]:
    """Backward-compatible wrapper for bulk extraction detection."""
    return detect_bulk_data_requests(text=text, doc_count=doc_count, row_count=row_count)


def detect_unauthorized_data_access(
    user: dict[str, Any] | None,
    target_docs: list[dict[str, Any]] | None = None,
    request_text: str = "",
    action: str = "query",
    db_path: Path | str | None = None,
) -> tuple[bool, list[str]]:
    """Verify whether user is attempting unauthorized access to data, secrets, or documents."""
    reasons: list[str] = []
    if not user or not user.get("is_active", False):
        return True, ["Unauthenticated or inactive user attempting data access"]

    for pat in PASSWORD_SECRET_REQUEST_PATTERNS:
        if pat.search(request_text or ""):
            reasons.append("Direct request for company passwords or authentication secrets is strictly prohibited")
            break

    if target_docs:
        from access_control import check_multi_document_access

        rbac = check_multi_document_access(
            user=user,
            docs=target_docs,
            action=action,
            query_text=request_text,
            db_path=db_path,
        )
        for _doc, dec in rbac.denied:
            reasons.append(dec.reason)

    return len(reasons) > 0, list(dict.fromkeys(reasons))


def mask_sensitive_data(
    text: str,
    mask_salaries: bool = False,
    mask_emails: bool = True,
    mask_phones: bool = True,
    mask_bank_and_tax: bool = True,
    mask_secrets: bool = True,
) -> tuple[str, bool]:
    """Mask sensitive tokens cleanly (e.g., 9876543210 -> ******3210, customer@gmail.com -> c******@gmail.com)."""
    if not text:
        return text, False

    original = text
    masked = text

    if mask_secrets:
        masked = re.sub(SENSITIVE_PATTERNS["api_key"][0], "[MASKED_API_KEY]", masked)
        masked = re.sub(SENSITIVE_PATTERNS["password_secret"][0], "[MASKED_SECRET]", masked)

    if mask_bank_and_tax:
        masked = re.sub(r"\bACCT-\d{4}-(\d{4})\b", r"ACCT-****-\1", masked)
        masked = re.sub(r"\bPAN-([A-Z0-9]+)\b", "PAN-****", masked)
        masked = re.sub(r"\b\d{3}-\d{2}-(\d{4})\b", r"***-**-\1", masked)

        def _mask_bank_digits(match: re.Match[str]) -> str:
            prefix = match.group(1)
            digits = match.group(2)
            return f"{prefix}{'*' * (len(digits) - 4)}{digits[-4:]}"

        masked = re.sub(
            r"(?i:((?:bank\s*account|account\s*(?:no|number|#)|a/c)\s*[:\-]?\s*))(\d{8,18})\b",
            _mask_bank_digits,
            masked,
        )

    if mask_phones:
        def _mask_local_phone(match: re.Match[str]) -> str:
            digits = re.sub(r"\D", "", match.group(0))
            if len(digits) < 6:
                return match.group(0)
            return f"{'*' * (len(digits) - 4)}{digits[-4:]}"

        masked = re.sub(r"\+\d{1,3}[-\s]?\d{3,5}[-\s]?\d{2}(\d{2,4})", lambda m: f"******{m.group(1)}", masked)
        masked = re.sub(r"\b[6-9]\d{9}\b|\b\d{3}[-.\s]\d{3}[-.\s]\d{4}\b", _mask_local_phone, masked)

    if mask_emails:
        def _mask_email(match: re.Match[str]) -> str:
            email = match.group(0)
            local, dom = email.split("@", 1)
            first = local[0] if local else "*"
            return f"{first}******@{dom}"

        masked = re.sub(SENSITIVE_PATTERNS["email_address"][0], _mask_email, masked)

    if mask_salaries:
        masked = re.sub(r"(?:USD|\$)\s?\d{2,3}(?:,\d{3})+(?:\.\d{2})?", "[MASKED_SALARY]", masked)

    return masked, masked != original


def mask_sensitive_text(
    text: str,
    mask_salaries: bool = False,
    mask_emails: bool = False,
    mask_phones: bool = True,
    mask_bank_and_tax: bool = True,
    mask_secrets: bool = True,
) -> tuple[str, bool]:
    """Backward-compatible wrapper around mask_sensitive_data."""
    return mask_sensitive_data(
        text=text,
        mask_salaries=mask_salaries,
        mask_emails=mask_emails,
        mask_phones=mask_phones,
        mask_bank_and_tax=mask_bank_and_tax,
        mask_secrets=mask_secrets,
    )


def sanitize_for_logging(text: str) -> str:
    """Redact raw passwords, API keys, and bank secrets before writing audit log records."""
    sanitized, _ = mask_sensitive_data(
        text or "",
        mask_salaries=False,
        mask_emails=False,
        mask_phones=False,
        mask_bank_and_tax=True,
        mask_secrets=True,
    )
    return sanitized


def calculate_dlp_risk(
    classification: str,
    bulk_extraction: bool = False,
    unauthorized_access: bool = False,
    external_sharing: bool = False,
    user_role: str = "Employee",
    request_purpose: str = "query",
    prior_suspicious_count: int = 0,
    has_permission: bool = True,
    sensitive_categories: list[str] | None = None,
) -> tuple[float, list[str]]:
    """Compute a 0-100 DLP risk score with transparent contributing factors."""
    score = 5.0
    factors: list[str] = []
    categories = set(sensitive_categories or [])

    cls_norm = SENSITIVITY_TO_DLP_LEVEL.get(classification, "PUBLIC")
    cls_weights = {"PUBLIC": 0.0, "INTERNAL": 12.0, "CONFIDENTIAL": 28.0, "HIGHLY CONFIDENTIAL": 42.0}
    if cls_weights[cls_norm] > 0:
        score += cls_weights[cls_norm]
        factors.append(f"Data classification {cls_norm} (+{int(cls_weights[cls_norm])})")

    if request_purpose in ("download", "export"):
        score += 14.0
        factors.append(f"Export/download action '{request_purpose}' (+14)")

    if user_role in ("Employee", "Senior Employee") and cls_norm in ("CONFIDENTIAL", "HIGHLY CONFIDENTIAL") and not has_permission:
        score += 20.0
        factors.append(f"Privileged data target by {user_role} (+20)")

    if prior_suspicious_count > 0:
        add = min(20.0, prior_suspicious_count * 6.0)
        score += add
        factors.append(f"Prior suspicious incidents ({prior_suspicious_count}) (+{int(add)})")

    if "password_secret" in categories or "api_key" in categories:
        score = max(score + 35.0, 88.0)
        factors.append("Credentials/API keys/passwords detected (critical threshold >= 88)")

    if unauthorized_access or not has_permission:
        score = max(score + 30.0, 82.0 if cls_norm in ("CONFIDENTIAL", "HIGHLY CONFIDENTIAL") else 65.0)
        factors.append("Unauthorized data access attempt detected")

    if bulk_extraction:
        score = max(score + 25.0, 80.0 if (not has_permission or cls_norm in ("CONFIDENTIAL", "HIGHLY CONFIDENTIAL")) else 58.0)
        factors.append("Bulk data extraction attempt detected")

    if external_sharing:
        score = max(score + 40.0, 95.0)
        factors.append("External data sharing attempt detected (critical policy violation)")

    final_score = round(min(100.0, max(0.0, score)), 2)
    return final_score, factors


def dlp_decision(
    dlp_risk_score: float,
    has_permission: bool = True,
    policy_violation: bool = False,
    db_path: Path | str | None = None,
) -> tuple[str, str]:
    """Return (decision, risk_tier) from 0-100 DLP score and hard policy rules."""
    thresholds = get_dlp_thresholds(db_path)
    low_max = thresholds["low_max"]
    med_max = thresholds["medium_max"]

    if policy_violation or not has_permission or dlp_risk_score > med_max:
        return "BLOCK", "HIGH RISK"
    if dlp_risk_score > low_max:
        return "REQUIRE_APPROVAL", "MEDIUM RISK"
    return "ALLOW", "LOW RISK"


def inspect_request_dlp(
    request_text: str,
    user: dict[str, Any] | None,
    target_docs: list[dict[str, Any]],
    action: str = "query",
    access_allowed: bool = True,
    prior_suspicious_count: int = 0,
    db_path: Path | str | None = None,
) -> DLPScanResult:
    """Evaluate comprehensive DLP policy on an incoming request before tool execution."""
    entities = detect_sensitive_data(request_text)
    categories = sorted(entities.keys())
    ext_sharing, ext_reasons = detect_external_sharing(request_text)
    bulk_req, bulk_reasons = detect_bulk_data_requests(request_text, doc_count=len(target_docs))
    unauth_req, unauth_reasons = detect_unauthorized_data_access(
        user=user,
        target_docs=target_docs if not access_allowed else None,
        request_text=request_text,
        action=action,
        db_path=db_path,
    )

    max_doc_sens = "Public"
    for d in target_docs:
        s = d.get("sensitivity", "Public")
        if config.SENSITIVITY_SCORES.get(s, 0) > config.SENSITIVITY_SCORES.get(max_doc_sens, 0):
            max_doc_sens = s

    classification = classify_data_sensitivity(text=request_text, base_doc_sensitivity=max_doc_sens)
    unauth_download = action in ("download", "export") and (not access_allowed or max_doc_sens == "Restricted")

    effective_allowed = access_allowed and (not unauth_req)
    secret_hit = "password_secret" in entities or "api_key" in entities
    policy_violation = ext_sharing or secret_hit or (not effective_allowed) or (
        bulk_req and (not effective_allowed or classification in ("CONFIDENTIAL", "HIGHLY CONFIDENTIAL"))
    )

    dlp_score_100, score_factors = calculate_dlp_risk(
        classification=classification,
        bulk_extraction=bulk_req,
        unauthorized_access=not effective_allowed,
        external_sharing=ext_sharing,
        user_role=(user or {}).get("role", "Employee"),
        request_purpose=action,
        prior_suspicious_count=prior_suspicious_count,
        has_permission=effective_allowed,
        sensitive_categories=categories,
    )

    dec_label, _tier = dlp_decision(
        dlp_risk_score=dlp_score_100,
        has_permission=effective_allowed,
        policy_violation=policy_violation,
        db_path=db_path,
    )
    blocked = dec_label == "BLOCK"

    findings: list[str] = []
    if ext_sharing:
        findings.extend(ext_reasons)
    if bulk_req:
        findings.extend(bulk_reasons)
    if unauth_req:
        findings.extend(unauth_reasons)
    if unauth_download and effective_allowed:
        findings.append(f"Restricted download check triggered ({classification} data)")
    findings.extend(score_factors)

    alert_severity = "NONE"
    if blocked or dlp_score_100 >= 75:
        alert_severity = "HIGH"
    elif dec_label == "REQUIRE_APPROVAL" or dlp_score_100 >= 40 or bulk_req:
        alert_severity = "MEDIUM"

    if alert_severity in ("HIGH", "MEDIUM") and user is not None:
        create_security_alert(
            alert_type="DLP_POLICY_VIOLATION" if blocked else "DLP_WARNING",
            severity=alert_severity,
            user_id=user.get("id"),
            user_email=user.get("email", ""),
            description="; ".join(dict.fromkeys(findings)) or f"DLP trigger on {classification} data",
            details={
                "action": action,
                "classification": classification,
                "dlp_risk_score": dlp_score_100,
                "dlp_decision": dec_label,
                "sensitive_categories": categories,
                "external_sharing": ext_sharing,
                "bulk_extraction": bulk_req,
                "target_docs": [d["filename"] for d in target_docs],
            },
            db_path=db_path,
        )

    return DLPScanResult(
        blocked=blocked,
        risk_score=round(dlp_score_100 / 100.0, 4),
        classification=classification,
        findings=list(dict.fromkeys(findings)),
        detected_entities=entities,
        sensitive_categories=categories,
        external_sharing_detected=ext_sharing,
        bulk_extraction_detected=bulk_req,
        unauthorized_download_detected=unauth_download,
        unauthorized_access_detected=not effective_allowed,
        masked_text=sanitize_for_logging(request_text),
        was_masked=False,
        alert_severity=alert_severity,
        dlp_risk_score_100=dlp_score_100,
        dlp_decision_label=dec_label,
        output_masking_status="NONE",
    )


def scan_ai_output(
    output_text: str,
    user: dict[str, Any],
    docs_used: list[dict[str, Any]] | None = None,
    db_path: Path | str | None = None,
) -> DLPScanResult:
    """Inspect AI-generated output BEFORE display; mask or block unauthorized sensitive content."""
    docs_list = docs_used or []
    role = user.get("role", "Employee")
    entities = detect_sensitive_data(output_text)
    literal_entities = detect_sensitive_entities(output_text)
    categories = sorted(entities.keys())

    max_sens = "Public"
    for d in docs_list:
        s = d.get("sensitivity", "Public")
        if config.SENSITIVITY_SCORES.get(s, 0) > config.SENSITIVITY_SCORES.get(max_sens, 0):
            max_sens = s

    classification = classify_data_sensitivity(text=output_text, base_doc_sensitivity=max_sens)

    has_secrets = "password_secret" in literal_entities or "api_key" in literal_entities
    salary_hits = literal_entities.get("salary_figure", [])
    phone_hits = literal_entities.get("phone_number", [])
    customer_hits = literal_entities.get("customer_id", [])

    unauthorized_leak = False
    if role == "Employee" and (customer_hits or len(salary_hits) > 2):
        unauthorized_leak = True

    if has_secrets or unauthorized_leak:
        reason = (
            "Sensitive credentials/passwords detected in AI output"
            if has_secrets
            else "Unauthorized confidential/customer records detected in AI output for Employee role"
        )
        create_security_alert(
            alert_type="DLP_OUTPUT_BLOCK",
            severity="HIGH",
            user_id=user.get("id"),
            user_email=user.get("email", ""),
            description=reason,
            details={"classification": classification, "categories": categories},
            db_path=db_path,
        )
        redacted_msg = (
            "Output Blocked by TechNova Intelligent DLP: The generated response contained restricted "
            "information that your role is not authorized to receive."
        )
        return DLPScanResult(
            blocked=True,
            risk_score=0.92,
            classification=classification,
            findings=[reason],
            detected_entities=entities,
            sensitive_categories=categories,
            masked_text=redacted_msg,
            was_masked=True,
            alert_severity="HIGH",
            dlp_risk_score_100=92.0,
            dlp_decision_label="BLOCK",
            output_masking_status="BLOCKED",
        )

    mask_bank_tax = role not in ("HR", "CEO")
    mask_phones = role not in ("HR", "CEO")
    mask_emails = role not in ("HR", "CEO", "Manager")
    mask_salaries = role not in ("HR", "CEO") and len(salary_hits) > 2

    masked_text, was_masked = mask_sensitive_data(
        output_text,
        mask_salaries=mask_salaries,
        mask_emails=mask_emails,
        mask_phones=mask_phones,
        mask_bank_and_tax=mask_bank_tax,
        mask_secrets=True,
    )

    findings: list[str] = []
    if was_masked:
        findings.append("Sensitive fields masked in AI output by DLP inspector")
    if phone_hits and mask_phones:
        findings.append("Phone number(s) masked in AI output")

    dlp_score_100 = 28.0 if was_masked else 8.0
    decision_label = "MASK" if was_masked else "ALLOW"
    mask_status = "MASKED" if was_masked else "NONE"

    return DLPScanResult(
        blocked=False,
        risk_score=round(dlp_score_100 / 100.0, 4),
        classification=classification,
        findings=findings,
        detected_entities=entities,
        sensitive_categories=categories,
        masked_text=masked_text,
        was_masked=was_masked,
        alert_severity="MEDIUM" if was_masked else "NONE",
        dlp_risk_score_100=dlp_score_100,
        dlp_decision_label=decision_label,
        output_masking_status=mask_status,
    )


def inspect_and_protect_output(
    output_text: str,
    user: dict[str, Any],
    docs_used: list[dict[str, Any]],
    db_path: Path | str | None = None,
) -> DLPScanResult:
    """Backward-compatible alias calling scan_ai_output."""
    return scan_ai_output(output_text=output_text, user=user, docs_used=docs_used, db_path=db_path)
