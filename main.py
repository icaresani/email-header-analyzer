from email import policy
from email.parser import BytesParser

HEADERS_TO_SHOW = ["From", "Reply-To", "Return-Path", "To", "Subject", "Date", "Message-ID"]


def load_email(path):
    with open(path, "rb") as file:
        return BytesParser(policy=policy.default).parse(file)


message = load_email("samples/phishing.eml")

for header in HEADERS_TO_SHOW:
    print(f"{header}: {message[header]}")

received = message.get_all("Received", [])
print(f"\nReceived headers: {len(received)}")