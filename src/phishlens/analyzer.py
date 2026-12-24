from __future__ import annotations

import ipaddress
import re
import unicodedata
from dataclasses import dataclass
from urllib.parse import urlsplit

MAX_TEXT, MAX_URL = 10_000, 2_048
URGENCY = (
    "hemen",
    "acil",
    "son uyarı",
    "son uyari",
    "hesabınız askıya",
    "hesabiniz askiya",
    "şifrenizi doğrula",
    "sifrenizi dogrula",
    "urgent",
    "final warning",
    "account suspended",
    "verify now",
    "act now",
    "payment failed",
)
SENSITIVE = (
    "password",
    "otp",
    "verification code",
    "şifre",
    "sifre",
    "doğrulama kodu",
    "dogrulama kodu",
)
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "is.gd", "ow.ly"}
LOOKALIKES = {
    "paypa1": "paypal",
    "micr0soft": "microsoft",
    "g00gle": "google",
    "faceb00k": "facebook",
}


@dataclass(frozen=True)
class Finding:
    code: str
    weight: int
    message: str


@dataclass(frozen=True)
class AnalysisResult:
    score: int
    risk: str
    findings: tuple[Finding, ...]

    def as_dict(self) -> dict[str, object]:
        return {
            "score": self.score,
            "risk": self.risk,
            "findings": [finding.__dict__ for finding in self.findings],
        }


def _bounded_string(value: str | None, *, name: str, limit: int) -> str:
    if value is None:
        return ""
    if not isinstance(value, str):
        raise TypeError(f"{name} must be a string")
    return value[:limit]


def _norm(value: str) -> str:
    lowered = unicodedata.normalize("NFKC", value).lower()
    # "İ".lower() is "i" plus a combining dot, which would hide "ACİL" from the phrase lists
    return " ".join(lowered.replace("i\u0307", "i").split())


def _has_phrase(text: str, phrases: tuple[str, ...]) -> bool:
    """Match at the start of a word only: "acilen" contains "acil", "facility" does not."""
    return any(re.search(rf"\b{re.escape(phrase)}", text) for phrase in phrases)


def _urls(text: str) -> list[str]:
    return re.findall(r"https?://[^\s<>'\"]{1,2048}", text[:MAX_TEXT], flags=re.I)[:8]


def _url_findings(url: str) -> list[Finding]:
    findings: list[Finding] = []
    try:
        parsed = urlsplit(url[:MAX_URL])
    except ValueError:
        return [Finding("malformed_url", 20, "URL biçimi geçersiz.")]

    host = (parsed.hostname or "").lower().strip(".")
    if not host:
        return [Finding("missing_host", 20, "URL içinde alan adı bulunamadı.")]
    if parsed.scheme.lower() == "http":
        findings.append(Finding("plain_http", 12, "URL HTTPS yerine HTTP kullanıyor."))
    try:
        ipaddress.ip_address(host.strip("[]"))
        findings.append(Finding("ip_literal", 18, "URL doğrudan IP adresi kullanıyor."))
    except ValueError:
        pass
    if host in SHORTENERS:
        findings.append(Finding("shortener", 14, "Kısa bağlantı gerçek hedefi gizleyebilir."))
    if len(host.split(".")) > 4:
        findings.append(Finding("many_subdomains", 8, "Olağandışı sayıda alt alan adı var."))
    for fake, real in LOOKALIKES.items():
        if fake in _norm(host):
            findings.append(
                Finding(
                    "brand_lookalike",
                    28,
                    f"Alan adı {real} markasına benzeyen karakter değişimi içeriyor.",
                )
            )
            break

    path_and_query = _norm(f"{parsed.path} {parsed.query}")
    credential_terms = (
        "login",
        "signin",
        "verify",
        "password",
        "giris",
        "giriş",
        "sifre",
        "şifre",
    )
    if any(term in path_and_query for term in credential_terms):
        findings.append(
            Finding("credential_path", 12, "URL yolu kimlik bilgisi / doğrulama dili içeriyor.")
        )
    if "@" in parsed.netloc:
        findings.append(Finding("userinfo_trick", 22, "URL @ sözdizimiyle hedefi gizleyebilir."))
    if len(url) > 180:
        findings.append(Finding("very_long_url", 8, "URL olağandışı derecede uzun."))
    return findings


def analyze(*, text: str | None = "", url: str | None = "") -> AnalysisResult:
    """Return a bounded, deterministic advisory risk assessment without network access."""
    bounded_text = _bounded_string(text, name="text", limit=MAX_TEXT)
    bounded_url = _bounded_string(url, name="url", limit=MAX_URL)
    normalized = _norm(bounded_text)
    findings: list[Finding] = []
    if _has_phrase(normalized, URGENCY):
        findings.append(Finding("urgency_language", 18, "Acil işlem / hesap tehdidi dili algılandı."))
    if _has_phrase(normalized, SENSITIVE):
        findings.append(Finding("credential_request", 16, "Mesaj hassas kimlik bilgisi dili içeriyor."))

    candidates = ([bounded_url] if bounded_url else []) + _urls(bounded_text)
    seen: set[str] = set()
    for candidate in candidates:
        if candidate and candidate not in seen:
            seen.add(candidate)
            findings.extend(_url_findings(candidate))

    unique: dict[str, Finding] = {}
    for finding in findings:
        unique.setdefault(finding.code, finding)
    score = min(100, sum(finding.weight for finding in unique.values()))
    risk = "HIGH" if score >= 60 else "MEDIUM" if score >= 30 else "LOW"
    return AnalysisResult(score, risk, tuple(unique.values()))
