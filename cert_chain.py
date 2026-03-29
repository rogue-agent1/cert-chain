#!/usr/bin/env python3
"""X.509 certificate chain — creation and validation simulator."""
import hashlib, time, sys

class Certificate:
    def __init__(self, subject, issuer, public_key, not_before=None, not_after=None, is_ca=False):
        self.subject = subject; self.issuer = issuer; self.public_key = public_key
        self.not_before = not_before or time.time()
        self.not_after = not_after or time.time() + 365*86400
        self.is_ca = is_ca; self.serial = hashlib.sha256(f"{subject}{time.time()}".encode()).hexdigest()[:16]
        self.signature = self._sign()
    def _sign(self):
        data = f"{self.subject}{self.issuer}{self.public_key}{self.serial}"
        return hashlib.sha256(data.encode()).hexdigest()[:32]
    def verify_signature(self, issuer_cert):
        return self.issuer == issuer_cert.subject
    def is_valid(self, now=None):
        now = now or time.time()
        return self.not_before <= now <= self.not_after
    def __repr__(self):
        return f"Cert(subj={self.subject}, issuer={self.issuer}, ca={self.is_ca})"

def validate_chain(chain, trust_store):
    if not chain: return False, "Empty chain"
    for i, cert in enumerate(chain):
        if not cert.is_valid(): return False, f"{cert.subject}: expired"
        if i == len(chain) - 1:
            if cert.subject not in trust_store: return False, f"{cert.subject}: not trusted"
        else:
            if not cert.verify_signature(chain[i+1]): return False, f"{cert.subject}: bad issuer"
            if not chain[i+1].is_ca: return False, f"{chain[i+1].subject}: not a CA"
    return True, "Valid chain"

if __name__ == "__main__":
    root = Certificate("Root CA", "Root CA", "root-pub-key", is_ca=True)
    intermediate = Certificate("Intermediate CA", "Root CA", "inter-pub-key", is_ca=True)
    leaf = Certificate("www.example.com", "Intermediate CA", "leaf-pub-key")
    trust_store = {"Root CA"}
    chain = [leaf, intermediate, root]
    valid, msg = validate_chain(chain, trust_store)
    print(f"Chain: {' -> '.join(c.subject for c in chain)}")
    print(f"Valid: {valid} ({msg})")
    expired = Certificate("expired.com", "Root CA", "exp-key",
                          not_before=time.time()-86400*365, not_after=time.time()-86400)
    valid2, msg2 = validate_chain([expired, root], trust_store)
    print(f"\nExpired cert: {valid2} ({msg2})")
