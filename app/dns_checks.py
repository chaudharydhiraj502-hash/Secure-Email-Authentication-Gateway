"""DNS record lookup helpers. These inspect published records; they do not send mail."""
import dns.resolver

def lookup_txt(name: str):
    try:
        answers = dns.resolver.resolve(name, "TXT")
        return [b"".join(r.strings).decode("utf-8", "replace") for r in answers]
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return []
    except Exception as exc:
        return [f"DNS lookup error: {exc}"]

def check_domain(domain: str, selector: str = "default"):
    domain = domain.strip().strip(".")
    if not domain or any(c.isspace() for c in domain):
        raise ValueError("Enter a valid domain name.")
    spf = [x for x in lookup_txt(domain) if x.lower().startswith("v=spf1")]
    dkim = lookup_txt(f"{selector}._domainkey.{domain}")
    dmarc = [x for x in lookup_txt(f"_dmarc.{domain}") if x.lower().startswith("v=dmarc1")]
    return {"domain": domain, "spf": spf, "dkim": dkim, "dmarc": dmarc}
