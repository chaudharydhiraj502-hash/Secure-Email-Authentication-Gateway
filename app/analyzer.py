"""Conservative parser for Authentication-Results and common email headers."""
import re
from email import policy
from email.parser import Parser

AUTH_RE = re.compile(r"\b(spf|dkim|dmarc)\s*=\s*(pass|fail|softfail|neutral|none|temperror|permerror|policy| bestguesspass)\b", re.I)

def parse_headers(raw: str) -> dict:
    if not raw or not raw.strip():
        raise ValueError("Please provide raw email headers.")
    msg = Parser(policy=policy.default).parsestr(raw, headersonly=True)
    auth_results = msg.get_all("Authentication-Results", [])
    received_spf = msg.get_all("Received-SPF", [])
    results = {"spf": "none", "dkim": "none", "dmarc": "none"}
    evidence = []
    for value in auth_results:
        text = str(value)
        evidence.append(text)
        for match in AUTH_RE.finditer(text):
            key, status = match.group(1).lower(), match.group(2).lower().strip()
            if key in results:
                results[key] = status
    for value in received_spf:
        text = str(value)
        evidence.append("Received-SPF: " + text)
        match = re.search(r"^\s*(pass|fail|softfail|neutral|none|temperror|permerror)\b", text, re.I)
        if match and results["spf"] == "none":
            results["spf"] = match.group(1).lower()
    from_header = str(msg.get("From", ""))
    return {
        "from": from_header,
        "subject": str(msg.get("Subject", "")),
        "message_id": str(msg.get("Message-ID", "")),
        "results": results,
        "overall": "PASS" if all(results[k] == "pass" for k in results) else "REVIEW",
        "evidence": evidence,
        "note": "These are reported header results, not independent cryptographic or DNS verification. Trust Authentication-Results only when added by your trusted receiving mail system."
    }
