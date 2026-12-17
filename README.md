# Email Header Analyzer

A command-line tool written in Python that analyzes the headers of an email (`.eml` file)
to detect phishing signals: authentication failures, mismatched domains, suspicious
origins and links to unrelated domains.

## Features

- Shows the main headers: From, Reply-To, Return-Path, To, Subject, Date and Message-ID
- Extracts the domain of each sender-related header and compares it with the From domain
- Reads SPF, DKIM and DMARC results from the `Authentication-Results` header
- Rebuilds the route of the email from the `Received` headers, from origin to destination
- Flags origin servers without reverse DNS
- Extracts links from the body and flags those pointing to unrelated domains
- Rates each signal (high, medium or low) and gives a verdict with its reasons

## Requirements

- Python 3.10 or higher (only the standard library is used)

## Usage

```
python main.py samples/phishing.eml
python main.py samples/legit.eml
python main.py --help
```

To analyze a real email, download it as `.eml` (in Gmail: open the email, menu ⋮,
"Download message") and save it in the `private/` folder, which is excluded from Git.

## Signals

| Level | Signal |
| --- | --- |
| High | SPF or DMARC failed |
| Medium | Reply-To, Return-Path or Message-ID domain differs from the From domain |
| Medium | Link to an unrelated domain when DMARC did not pass |
| Low | SPF, DKIM or DMARC missing |
| Low | Origin server without reverse DNS |
| Low | Link to an unrelated domain when DMARC passed |

The most severe signal decides the verdict: **HIGH RISK**, **SUSPICIOUS**, **LOW RISK**
or **NO SIGNALS FOUND**.

## Sample data

The emails in `samples/` are fictitious. They use domains reserved for documentation
(`.example` and `.test`, RFC 2606) and IP addresses from the documentation ranges (RFC 5737).

## Limitations

- Domains are only treated as the same organization when one is a subdomain of the other.
  Companies that use several unrelated domains (for example, one for alerts and another
  for their website) can produce low-level signals.
- The tool trusts the topmost `Authentication-Results` header, written by the receiving
  mail server.
- The body content (urgency, requests for credentials) is not analyzed.
- Passing SPF, DKIM and DMARC proves where an email came from, not that the sender is
  trustworthy: an attacker can authenticate their own look-alike domain.

## What I learned

- How email travels between servers and how to read `Received` headers from bottom to top
- What SPF, DKIM and DMARC verify, and why DMARC alignment matters
- Which headers can be forged and which ones can be trusted
- Parsing emails with Python's `email` module and extracting data with regular expressions
- Finding and fixing false positives when moving from test data to real emails

## Disclaimer

This tool is for educational purposes.