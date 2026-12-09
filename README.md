# Secure Email Authentication Gateway

A Python/Flask educational project for inspecting SPF, DKIM, and DMARC evidence in raw email headers and checking the corresponding DNS TXT records.

## Features
- Paste raw email headers and parse `Authentication-Results` and `Received-SPF`.
- Summarize SPF, DKIM, and DMARC as PASS/FAIL/other reported states.
- Inspect SPF, DKIM selector, and DMARC TXT records with DNS.
- Generate a 2048-bit RSA key pair for DKIM publication.
- Sample headers and automated tests.

## Important security and accuracy notes
The header analyzer parses results reported by a receiving mail server. It does **not** independently validate DKIM signatures or prove SPF/DMARC outcomes. A forged `Authentication-Results` header is possible; trust only results inserted by your trusted receiving system. DNS lookup checks record presence only. Real end-to-end validation requires a domain you control, correct DNS, and an authorized outbound/receiving mail server.

## Windows CMD setup
```cmd
cd secure-email-authentication-gateway
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
```

## Run the web app
```cmd
python -m app.main
```
Open http://127.0.0.1:5000

## Run tests
```cmd
python -m pytest -q
```

## Generate DKIM keys
```cmd
python scripts\generate_dkim_keys.py --selector default
```
The script prints a DNS TXT value. Replace `YOUR_DOMAIN` with a domain you administer. Never upload the private key to GitHub. The generated `keys/` folder is ignored by Git.

## DNS record examples (replace placeholders)
### SPF
Publish one SPF TXT record at the domain apex. Example only:
```
v=spf1 ip4:203.0.113.10 include:YOUR_MAIL_PROVIDER -all
```
Use the actual sending services/IPs authorized for your domain. Do not publish multiple SPF records.

### DKIM
Publish the generated public key at:
```
default._domainkey.YOUR_DOMAIN
```
TXT value format:
```
v=DKIM1; k=rsa; p=BASE64_PUBLIC_KEY
```
Configure your authorized mail transfer agent (MTA) or email provider to sign outgoing messages with the matching private key. Key generation alone does not sign email.

### DMARC: monitor first, enforce only after validation
Start with monitoring:
```
v=DMARC1; p=none; rua=mailto:dmarc-reports@YOUR_DOMAIN; adkim=r; aspf=r; pct=100
```
Review aggregate reports, confirm legitimate sources pass SPF or DKIM with alignment, and fix failures. Then move gradually to enforcement, for example:
```
v=DMARC1; p=quarantine; rua=mailto:dmarc-reports@YOUR_DOMAIN; adkim=r; aspf=r; pct=100
```
After validating impact, consider:
```
v=DMARC1; p=reject; rua=mailto:dmarc-reports@YOUR_DOMAIN; adkim=r; aspf=r; pct=100
```
Do not enforce blindly; misconfiguration can affect legitimate mail.

## Project structure
```
app/                 Flask routes, header parser, DNS lookup
templates/           Web interface
static/              CSS
scripts/              DKIM key generation helper
samples/              Sample passing/failing headers
tests/                Pytest tests
```

## Demonstration checklist
1. Start Flask and analyze `samples/sample_headers_pass.txt` (all three report pass).
2. Analyze `samples/sample_headers_fail.txt` (review required).
3. Run DNS check against a domain you control.
4. Generate DKIM keys and document the selector/public TXT record (redact private key).
5. Explain that DNS and header parsing are distinct from full live mail authentication.
