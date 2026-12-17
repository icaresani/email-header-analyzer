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
