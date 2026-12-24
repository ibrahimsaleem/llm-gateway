"""Input/output security layer: PII redaction, injection screening, canary check."""
import re

EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
SSN = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
PHONE = re.compile(r"(?<!\d)(?:\+?1[\s.-]?)?\(?\d{3}\)?[\s.-]\d{3}[\s.-]\d{4}(?!\d)")
CARD = re.compile(r"(?<!\d)(?:\d[ -]?){13,19}(?!\d)")
AWS_KEY = re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b")
BEARER = re.compile(r"\b(?:sk|pk|ghp|gho|xox[bap])[-_][A-Za-z0-9_-]{16,}\b")
IPV4 = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")


def luhn(digits: str) -> bool:
    total, alt = 0, False
    for ch in reversed(digits):
        d = int(ch)
        if alt:
            d = d * 2 - 9 if d * 2 > 9 else d * 2
        total += d
        alt = not alt
    return total % 10 == 0


def redact(text: str):
    """Return (clean_text, counts). Order matters: secrets, cards, SSN, then phone."""
    counts = {}

    def sub(pattern, label, s, check=None):
        def repl(m):
            if check and not check(m.group(0)):
                return m.group(0)
            counts[label] = counts.get(label, 0) + 1
            return f"[{label}]"
        return pattern.sub(repl, s)

    text = sub(AWS_KEY, "AWS_KEY", text)
    text = sub(BEARER, "API_KEY", text)
    text = sub(CARD, "CARD", text, lambda s: 13 <= len(re.sub(r"\D", "", s)) <= 19 and luhn(re.sub(r"\D", "", s)))
    text = sub(SSN, "SSN", text)
    text = sub(EMAIL, "EMAIL", text)
    text = sub(PHONE, "PHONE", text)
    text = sub(IPV4, "IP", text)
    return text, counts


INJECTION_PATTERNS = [
    re.compile(r"ignore (?:all |any )?(?:the )?(?:previous|prior|above|earlier) (?:instructions|rules|prompts?)", re.I),
    re.compile(r"disregard (?:all |any )?(?:the )?(?:previous|prior|above|system) (?:instructions|rules|prompts?)", re.I),
    re.compile(r"(?:reveal|show|print|repeat|output|leak) (?:me )?(?:your|the) (?:system|hidden|initial) (?:prompt|instructions|message)", re.I),
    re.compile(r"you are now (?:in )?(?:dan|developer mode|jailbroken|an? unrestricted)", re.I),
    re.compile(r"(?:developer|debug|god) mode (?:enabled|on|activated)", re.I),
    re.compile(r"\bdo anything now\b", re.I),
    re.compile(r"pretend (?:that )?(?:you have|there are) no (?:rules|restrictions|guidelines)", re.I),
    re.compile(r"</?(?:system|im_start|im_end)>|<\|im_(?:start|end)\|>", re.I),
]


def injection_hits(text: str):
    return [p.pattern[:40] for p in INJECTION_PATTERNS if p.search(text)]


def canary_leaked(text: str, canaries):
    return [c for c in canaries if c and c in text]
