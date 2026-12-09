"""Generate a 2048-bit RSA DKIM key pair for a domain you administer."""
import argparse
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization

p = argparse.ArgumentParser()
p.add_argument("--selector", default="default")
p.add_argument("--out", default="keys")
args = p.parse_args()
out = Path(args.out); out.mkdir(parents=True, exist_ok=True)
key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
private = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption())
public = key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
(out / f"{args.selector}.private.pem").write_bytes(private)
(out / f"{args.selector}.public.pem").write_bytes(public)
der = key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
import base64
pvalue = base64.b64encode(der).decode()
print(f"Private key: {out / (args.selector + '.private.pem')}")
print(f"Public key:  {out / (args.selector + '.public.pem')}")
print(f"Publish TXT at {args.selector}._domainkey.YOUR_DOMAIN:")
print(f"v=DKIM1; k=rsa; p={pvalue}")
print("Keep the private key secret. Configure your authorized MTA to sign outgoing mail with this key.")
