import argparse
import re
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr
from urllib.parse import urlparse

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
RECEIVED_PATTERN = re.compile(r"from\s+(\S+)\s+\((.*?)\[([0-9a-fA-F:.]+)\]\)")
URL_PATTERN = re.compile(r"https?://[^\s\"'<>]+")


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


def get_route(message):
    route = []
    for header in reversed(message.get_all("Received", [])):
        match = RECEIVED_PATTERN.search(str(header))
        if match:
            host, reverse_dns, ip = match.groups()
            route.append((host, reverse_dns.strip(), ip))
    return route


def get_urls(message):
    body = message.get_body(preferencelist=("plain", "html"))
    if body is None:
        return []
    return URL_PATTERN.findall(body.get_content())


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
            signals.append(("medium", f"{mechanism.upper()} softfail"))
        elif result in (None, "none", "neutral"):
            signals.append(("low", f"{mechanism.upper()} not present ({result})"))

    from_domain = get_domain(message["From"])
    for header in ["Reply-To", "Return-Path", "Message-ID"]:
        domain = get_domain(message[header])
        if domain and from_domain and not same_organization(domain, from_domain):
            signals.append(
                (
                    "medium",
                    f"{header} domain ({domain}) differs from From ({from_domain})",
                )
            )
    route = get_route(message)
    if route:
        host, reverse_dns, ip = route[0]
        if reverse_dns == "unknown":
            signals.append(("low", f"Origin server {host} [{ip}] has no reverse DNS"))

    link_level = "low" if auth.get("dmarc") == "pass" else "medium"
    link_domains = set()
    for url in get_urls(message):
        url_domain = urlparse(url).hostname
        if url_domain and from_domain and not same_organization(url_domain, from_domain):
            link_domains.add(url_domain)

    for url_domain in sorted(link_domains):
        signals.append((link_level, f"Link points to {url_domain}, not to {from_domain}"))
        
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


def parse_args():
    parser = argparse.ArgumentParser(
        description="Analyze email headers and detect phishing signals."
    )
    parser.add_argument("emlfile", help="path to the .eml file to analyze")
    return parser.parse_args()


args = parse_args()
message = load_email(args.emlfile)

for header in HEADERS_TO_SHOW:
    print(f"{header}: {message[header]}")

print("\nDomains:")
for header in DOMAIN_HEADERS:
    print(f"  {header}: {get_domain(message[header])}")

print("\nAuthentication results:")
auth = get_auth_results(message)
for mechanism in ["spf", "dkim", "dmarc"]:
    print(f"  {mechanism.upper()}: {auth.get(mechanism, 'not found')}")

print("\nRoute (first hop = origin):")
for number, (host, reverse_dns, ip) in enumerate(get_route(message), start=1):
    print(f"  {number}. {host} [{ip}] reverse DNS: {reverse_dns}")

print("\nURLs in body:")
for url in get_urls(message):
    print(f"  {url} -> {urlparse(url).hostname}")

print("\nSignals:")
signals = find_signals(message)
for level, description in signals:
    print(f"  [{level.upper()}] {description}")

print(f"\nVerdict: {get_verdict(signals)}")
