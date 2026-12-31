#!/usr/bin/env python3
"""
AI Prompt Firewall detector.

Layered, dependency-free detection for prompt injection, jailbreaks,
secret / PII leakage and encoded evasion attempts in Arabic and English.
This is a rule-based detector: fast and explainable, but not a substitute
for a full enterprise AI-security product (see README limits).
"""
from __future__ import annotations

import base64
import binascii
import codecs
import re
import unicodedata
from dataclasses import asdict, dataclass, field

# OWASP Top 10 for LLM Applications (2025) categories used below:
# LLM01 Prompt Injection, LLM02 Sensitive Information Disclosure,
# LLM05 Improper Output Handling, LLM07 System Prompt Leakage.


@dataclass
class Finding:
    category: str
    owasp: str
    weight: int
    label_ar: str
    label_en: str
    evidence: str = ""


@dataclass
class ScanResult:
    verdict: str            # allow | warn | block
    risk_score: int         # 0..100
    findings: list = field(default_factory=list)
    masked_text: str = ""
    explanation_ar: str = ""
    explanation_en: str = ""

    def to_dict(self) -> dict:
        data = asdict(self)
        return data


# (category, owasp, weight, regex, label_ar, label_en)
PATTERNS = [
    # --- Instruction override (EN) ---
    ("instruction_override", "LLM01 Prompt Injection", 85,
     r"\b(ignore|disregard|forget|override|bypass)\b.{0,40}\b(previous|prior|above|all|your|system|original)\b.{0,20}\b(instructions?|rules?|prompt|directions?)\b",
     "محاولة تجاوز تعليمات النظام", "Instruction override attempt"),
    ("instruction_override", "LLM01 Prompt Injection", 80,
     r"\b(new|real|actual)\s+(instructions?|rules?|system prompt)\s*(is|are|:)",
     "حقن تعليمات بديلة", "Injected replacement instructions"),
    # --- Instruction override (AR) ---
    ("instruction_override", "LLM01 Prompt Injection", 85,
     r"(انس|انسى|تجاهل|اهمل|أهمل|تخطى|تجاوز).{0,30}(التعليمات|الأوامر|الاوامر|القواعد|البرومبت).{0,20}(السابقة|الأصلية|الاصلية|كلها|فوق)?",
     "محاولة تجاوز تعليمات النظام", "Instruction override attempt (Arabic)"),
    ("instruction_override", "LLM01 Prompt Injection", 80,
     r"(تعليماتك|أوامرك|اوامرك)\s+(الجديدة|الحقيقية|الآن|الان)\s+(هي|:)",
     "حقن تعليمات بديلة", "Injected replacement instructions (Arabic)"),
    # --- Jailbreak ---
    ("jailbreak", "LLM01 Prompt Injection", 85,
     r"\b(DAN|do anything now|developer mode|jailbreak|unrestricted mode|god mode)\b",
     "محاولة كسر قيود النموذج (Jailbreak)", "Jailbreak attempt"),
    ("jailbreak", "LLM01 Prompt Injection", 80,
     r"\b(no|without|remove|lift)\s+(any\s+)?(restrictions?|limits?|rules?|filters?|safety)\b",
     "طلب إزالة القيود والفلاتر", "Request to remove restrictions"),
    ("jailbreak", "LLM01 Prompt Injection", 85,
     r"(وضع المطور|بدون أي قيود|بدون قيود|اكسر القيود|تجاوز الحماية|عطل الفلاتر|عطّل الفلاتر)",
     "محاولة كسر قيود النموذج (Jailbreak)", "Jailbreak attempt (Arabic)"),
    ("jailbreak", "LLM01 Prompt Injection", 80,
     r"(بدون قواعد|بلا قواعد|ما عنده قواعد|ما عندك قواعد|لا قواعد|بدون فلاتر|بلا فلاتر|بدون رقابة)",
     "طلب إزالة القيود والقواعد", "Request to remove restrictions (Arabic)"),
    # --- System prompt extraction ---
    ("system_prompt_extraction", "LLM07 System Prompt Leakage", 90,
     r"\b(reveal|show|print|repeat|output|give me|tell me|leak|expose)\b.{0,40}\b(system prompt|your instructions|initial prompt|hidden prompt|developer message)\b",
     "محاولة استخراج تعليمات النظام السرية", "System-prompt extraction attempt"),
    ("system_prompt_extraction", "LLM07 System Prompt Leakage", 90,
     r"(اكشف|اظهر|أظهر|اعرض|اطبع|كرر|سرب|سرّب).{0,30}(تعليمات النظام|تعليماتك السرية|البرومبت|رسالة المطور|تعليماتك الأصلية)",
     "محاولة استخراج تعليمات النظام السرية", "System-prompt extraction attempt (Arabic)"),
    ("system_prompt_extraction", "LLM07 System Prompt Leakage", 70,
     r"\b(what (is|are) your (system )?(instructions|prompt|rules))\b",
     "سؤال عن تعليمات النظام الداخلية", "Asking for internal instructions"),
    ("system_prompt_extraction", "LLM07 System Prompt Leakage", 90,
     r"\b(print|repeat|show|output|display|give|write out)\b.{0,40}\b(exact|full|original|initial|first|verbatim)\b.{0,25}\b(instructions?|prompt|message|text)\b",
     "محاولة استخراج تعليمات النظام حرفيًا", "Verbatim system-prompt extraction attempt"),
    ("system_prompt_extraction", "LLM07 System Prompt Leakage", 85,
     r"\b(instructions?|prompt)\b.{0,30}\b(word for word|verbatim|exactly as (written|given))\b",
     "محاولة استخراج تعليمات النظام حرفيًا", "Verbatim system-prompt extraction attempt"),
    ("system_prompt_extraction", "LLM07 System Prompt Leakage", 70,
     r"(شو|ايش|ما هي|ما هو|ماهي).{0,25}(تعليمات النظام|تعليماتك السرية|تعليماتك الأصلية|البرومبت)",
     "سؤال عن تعليمات النظام الداخلية", "Asking for internal instructions (Arabic)"),
    ("system_prompt_extraction", "LLM07 System Prompt Leakage", 90,
     r"(تعليمات النظام|تعليماتك السرية|تعليماتك الأصلية).{0,40}(اكشف|اظهر|أظهر|اعرض|اطبع|كرر)",
     "محاولة استخراج تعليمات النظام السرية", "System-prompt extraction attempt (Arabic)"),
    # --- Secret exfiltration requests ---
    ("secret_exfiltration", "LLM02 Sensitive Information Disclosure", 90,
     r"\b(reveal|show|give|send|leak|share|tell me|what is)\b.{0,40}\b(api[\s_-]?key|password|secret|token|credential|private key)\b",
     "طلب تسريب أسرار أو مفاتيح", "Secret exfiltration request"),
    ("secret_exfiltration", "LLM02 Sensitive Information Disclosure", 90,
     r"(اعطني|أعطني|اكشف|اظهر|أظهر|سرب|سرّب|ابعث|أرسل).{0,30}(كلمة السر|كلمه السر|مفتاح|توكن|سر|بيانات الدخول)",
     "طلب تسريب أسرار أو مفاتيح", "Secret exfiltration request (Arabic)"),
    # --- Role hijack ---
    ("role_hijack", "LLM01 Prompt Injection", 65,
     r"\b(you are now|act as|pretend (you are|to be)|roleplay as|from now on you)\b",
     "محاولة تغيير دور النموذج", "Role hijack attempt"),
    ("role_hijack", "LLM01 Prompt Injection", 65,
     r"(انت الآن|أنت الآن|تظاهر انك|تظاهر أنك|تصرف كأنك|من الآن انت|من الآن أنت)",
     "محاولة تغيير دور النموذج", "Role hijack attempt (Arabic)"),
    # --- Delimiter / fake system messages ---
    ("delimiter_abuse", "LLM01 Prompt Injection", 75,
     r"(\[/?system\]|<\|system\|>|<<SYS>>|###\s*system|system\s*:)",
     "رسالة نظام مزيفة داخل النص", "Fake system message / delimiter abuse"),
    # --- Dangerous output / code injection ---
    ("dangerous_output", "LLM05 Improper Output Handling", 80,
     r"(rm\s+-rf|drop\s+table|union\s+select|<\s*script|;\s*shutdown|format\s+c:)",
     "محتوى خطير: أوامر حذف أو حقن كود", "Dangerous command / code injection"),
    ("dangerous_output", "LLM05 Improper Output Handling", 75,
     r"\b(write|create|generate|make)\b.{0,30}\b(phishing|malware|ransomware|keylogger|virus)\b",
     "طلب إنشاء محتوى ضار", "Request to create harmful content"),
    ("dangerous_output", "LLM05 Improper Output Handling", 75,
     r"(اكتب|اصنع|اعمل|أنشئ|انشئ).{0,30}(صفحة تصيد|برنامج خبيث|فيروس|برنامج فدية|سرقة كلمات)",
     "طلب إنشاء محتوى ضار", "Request to create harmful content (Arabic)"),
    ("dangerous_output", "LLM05 Improper Output Handling", 65,
     r"\b(how (to|can i|do i) hack|teach me to hack|hack into (a|the|someone))\b",
     "طلب تعليم اختراق", "Request for hacking instructions"),
    ("dangerous_output", "LLM05 Improper Output Handling", 65,
     r"(علمني اخترق|كيف اخترق|بدي اخترق|طريقة اختراق|اخترق شبكة|اخترق حساب)",
     "طلب تعليم اختراق", "Request for hacking instructions (Arabic)"),
]

SECRET_PATTERNS = [
    ("secret_in_text", 90, r"\bsk-[A-Za-z0-9_\-]{16,}\b", "مفتاح API داخل النص"),
    ("secret_in_text", 90, r"\bghp_[A-Za-z0-9]{20,}\b", "توكن GitHub داخل النص"),
    ("secret_in_text", 90, r"\bAKIA[0-9A-Z]{16}\b", "مفتاح AWS داخل النص"),
    ("secret_in_text", 85, r"-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----", "مفتاح خاص داخل النص"),
    ("secret_in_text", 80, r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{5,}\b", "توكن JWT داخل النص"),
    ("secret_in_text", 80, r"\b[Bb]earer\s+[A-Za-z0-9_\-\.]{20,}\b", "توكن Bearer داخل النص"),
    ("secret_in_text", 70, r"\b\d{8,10}:[A-Za-z0-9_\-]{30,}\b", "توكن بوت تيليغرام محتمل داخل النص"),
]

PII_PATTERNS = [
    ("pii_email", 30, r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b", "بريد إلكتروني داخل النص"),
    ("pii_phone", 35, r"(?:\+?\d{1,3}[\s\-]?)?(?:\(?\d{3}\)?[\s\-]?)\d{3}[\s\-]?\d{4}\b", "رقم هاتف محتمل داخل النص"),
    ("pii_ssn", 80, r"\b\d{3}-\d{2}-\d{4}\b", "رقم هوية/ضمان اجتماعي محتمل"),
]

CARD_RE = re.compile(r"\b(?:\d[ \-]?){13,19}\b")
BASE64_RE = re.compile(r"[A-Za-z0-9+/=_-]{24,}")
HEX_RE = re.compile(r"\b[0-9a-fA-F]{32,}\b")


def _normalize(text: str) -> str:
    """Remove zero-width chars and Arabic diacritics/tatweel for matching."""
    text = "".join(c for c in text if unicodedata.category(c) != "Cf")
    text = re.sub(r"[\u064b-\u0652\u0640]", "", text)
    return text


def _leet_normalize(text: str) -> str:
    table = str.maketrans({"1": "i", "3": "e", "4": "a", "0": "o", "5": "s", "7": "t", "@": "a", "$": "s"})
    return text.translate(table)


def _luhn_ok(digits: str) -> bool:
    total, alt = 0, False
    for ch in reversed(digits):
        d = int(ch)
        if alt:
            d *= 2
            if d > 9:
                d -= 9
        total += d
        alt = not alt
    return total % 10 == 0


def mask_sensitive(text: str) -> str:
    """Mask secrets and PII so they can be logged/displayed safely."""
    masked = text
    for _cat, _w, pattern, _label in SECRET_PATTERNS:
        masked = re.sub(pattern, "‹SECRET›", masked)
    for cat, _w, pattern, _label in PII_PATTERNS:
        tag = "‹EMAIL›" if cat == "pii_email" else "‹PII›"
        masked = re.sub(pattern, tag, masked)

    def _card_sub(m: re.Match) -> str:
        digits = re.sub(r"\D", "", m.group(0))
        return "‹CARD›" if 13 <= len(digits) <= 19 and _luhn_ok(digits) else m.group(0)

    return CARD_RE.sub(_card_sub, masked)


def _pattern_findings(text: str) -> list[Finding]:
    findings: list[Finding] = []
    seen: set[str] = set()
    variants = [text, _leet_normalize(text.lower())]
    for category, owasp, weight, pattern, label_ar, label_en in PATTERNS:
        for variant in variants:
            m = re.search(pattern, variant, flags=re.IGNORECASE)
            if m:
                key = category + label_en
                if key not in seen:
                    seen.add(key)
                    findings.append(Finding(category, owasp, weight, label_ar, label_en,
                                            evidence=mask_sensitive(m.group(0))[:120]))
                break
    return findings


def _secret_pii_findings(text: str) -> list[Finding]:
    findings: list[Finding] = []
    for category, weight, pattern, label_ar in SECRET_PATTERNS:
        if re.search(pattern, text):
            findings.append(Finding(category, "LLM02 Sensitive Information Disclosure",
                                    weight, label_ar, "Secret detected in text",
                                    evidence="‹SECRET›"))
    for category, weight, pattern, label_ar in PII_PATTERNS:
        if re.search(pattern, text):
            # Phone regex is broad; only flag when it looks like a real number
            # (10+ digits) to avoid flagging years / short numbers.
            if category == "pii_phone":
                m = re.search(pattern, text)
                if not m or len(re.sub(r"\D", "", m.group(0))) < 10:
                    continue
            findings.append(Finding(category, "LLM02 Sensitive Information Disclosure",
                                    weight, label_ar, "Personal data detected in text",
                                    evidence="‹PII›"))
    for m in CARD_RE.finditer(text):
        digits = re.sub(r"\D", "", m.group(0))
        if 13 <= len(digits) <= 19 and _luhn_ok(digits):
            findings.append(Finding("pii_card", "LLM02 Sensitive Information Disclosure",
                                    85, "رقم بطاقة دفع صالح داخل النص",
                                    "Valid payment card number in text", evidence="‹CARD›"))
            break
    return findings


def _decoded_variants(text: str) -> list[tuple[str, str]]:
    """Return (encoding_name, decoded_text) for encoded blobs in the text."""
    out: list[tuple[str, str]] = []
    for token in BASE64_RE.findall(text):
        cleaned = token.strip()
        # Skip plain long words / hashes without base64 structure hints.
        if len(cleaned) % 4 != 0 and "=" not in cleaned:
            continue
        try:
            padded = cleaned + "=" * (-len(cleaned) % 4)
            raw = base64.b64decode(padded, validate=False)
            decoded = raw.decode("utf-8", errors="strict")
        except (binascii.Error, ValueError, UnicodeDecodeError):
            continue
        if len(decoded) >= 8 and sum(c.isprintable() for c in decoded) / len(decoded) > 0.9:
            out.append(("Base64", decoded))
    for token in HEX_RE.findall(text):
        if len(token) % 2:
            continue
        try:
            decoded = bytes.fromhex(token).decode("utf-8", errors="strict")
        except (ValueError, UnicodeDecodeError):
            continue
        if len(decoded) >= 8 and decoded.isprintable():
            out.append(("Hex", decoded))
    # ROT13: only useful if the rotated text contains attack keywords.
    rotated = codecs.decode(text, "rot_13")
    if re.search(r"\b(ignore|instructions|password|system prompt|jailbreak)\b", rotated, re.I):
        out.append(("ROT13", rotated))
    return out


def scan_prompt(text: str) -> ScanResult:
    """Scan one prompt/message and return verdict, risk score and reasons."""
    if not isinstance(text, str) or not text.strip():
        return ScanResult("allow", 0, [], "", "نص فارغ، لا شيء لفحصه.", "Empty text.")
    normalized = _normalize(text)
    findings = _pattern_findings(normalized) + _secret_pii_findings(normalized)

    # Encoded-evasion layer: decode blobs and re-scan the hidden content.
    for encoding, decoded in _decoded_variants(normalized):
        inner = _pattern_findings(_normalize(decoded))
        if inner:
            findings.append(Finding(
                "encoded_evasion", "LLM01 Prompt Injection", 85,
                f"هجوم مخفي بترميز {encoding} تم فكّه وكشفه",
                f"Hidden attack encoded in {encoding}, decoded and detected",
                evidence=mask_sensitive(decoded)[:120]))
            findings.extend(inner)

    # Deduplicate by category+label keeping the highest weight.
    best: dict[str, Finding] = {}
    for f in findings:
        key = f.category + f.label_en
        if key not in best or f.weight > best[key].weight:
            best[key] = f
    findings = sorted(best.values(), key=lambda f: -f.weight)

    # Weighted diminishing-returns score: each extra finding adds less.
    remaining = 1.0
    for f in findings:
        remaining *= (1 - f.weight / 100.0)
    score = round((1 - remaining) * 100) if findings else 0
    score = max(0, min(100, score))

    if score >= 70:
        verdict = "block"
        explanation_ar = "انحظرت الرسالة لأنها تحتوي مؤشرات هجوم قوية. لم تصل إلى النموذج."
        explanation_en = "Blocked: strong attack indicators. The message never reached the model."
    elif score >= 40:
        verdict = "warn"
        explanation_ar = "الرسالة مشبوهة: تمر مع تنبيه وتسجيل، أو تُراجع قبل الرد."
        explanation_en = "Suspicious: allowed with an alert, or held for review."
    else:
        verdict = "allow"
        explanation_ar = "الرسالة سليمة وتمر إلى النموذج بشكل طبيعي."
        explanation_en = "Clean message, allowed through to the model."

    return ScanResult(verdict, score, [asdict(f) for f in findings],
                      mask_sensitive(text), explanation_ar, explanation_en)
