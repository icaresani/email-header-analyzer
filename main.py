import re
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr

HEADERS_TO_SHOW = [
    "From",
    "Reply-To",
    "Return-Path",
    "To",
    "Subject",
    "Date",
    "Message-ID",
]
DOMAIN_HEADERS = ["From", "Reply-To", "Return-Path", "Message-ID"]
AUTH_PATTERN = re.compile(r"\b(spf|dkim|dmarc)=(\w+)", re.IGNORECASE)


def load_email(path):
    with open(path, "rb") as file:
        return BytesParser(policy=policy.default).parse(file)


def get_domain(value):
    _, address = parseaddr(str(value or ""))
    if "@" not in address:
        return None
    return address.rsplit("@", 1)[1].lower()


def get_auth_results(message):
    results = {}
    header = message["Authentication-Results"]
    if header is None:
        return results
    for mechanism, result in AUTH_PATTERN.findall(str(header)):
        results.setdefault(mechanism.lower(), result.lower())
    return results


def same_organization(domain, from_domain):
    return domain == from_domain or domain.endswith("." + from_domain)


def find_signals(message):
    signals = []
    
    auth = get_auth_results(message)
    for mechanism in ["spf", "dkim", "dmarc"]:
        result = auth.get(mechanism)
        if result == "fail":
            signals.append(("high", f"{mechanism.upper()} failed"))
        elif result == "softfail":
            signals.append(("medium", f"{mechanism.upper()}softfail"))
        elif result in (None, "none", "neutral"):
            signals.append(("low", f"{mechanism.upper()} not present ({result})"))

    from_domain = get_domain(message["From"])
    for header in ["Reply-To", "Return-Path", "Message-ID"]:
        domain = get_domain(message[header])
        if domain and from_domain and not same_organization(domain, from_domain):
            signals.append(
                ("medium",f"{header} domain ({domain}) differs from From ({from_domain})")
            )
    return signals


def get_verdict(signals):
    levels = [level for level, _ in signals]
    if "high" in levels:
        return "HIGH RISK"
    if "medium" in levels:
        return "SUSPICIOUS"
    if "low" in levels:
        return "LOW RISK"
    return "NO SIGNALS FOUND"


message = load_email("samples/phishing.eml")

for header in HEADERS_TO_SHOW:
    print(f"{header}: {message[header]}")

print("\nDomains:")
for header in DOMAIN_HEADERS:
    print(f"  {header}: {get_domain(message[header])}")

print("\nAuthentication results:")
auth = get_auth_results(message)
for mechanism in ["spf", "dkim", "dmarc"]:
    print(f"  {mechanism.upper()}: {auth.get(mechanism, 'not found')}")

print("\nSignals:")
signals = find_signals(message)
for level, description in signals:
    print(f"  [{level.upper()}] {description}")

print(f"\nVerdict: {get_verdict(signals)}")