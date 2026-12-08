from Crypto.PublicKey import RSA, DSA, ECC, ElGamal
from Crypto.Random import get_random_bytes


def keys(pem, n, e):
    RSA.generate(2048)  # Noncompliant {{(PrivateKey) RSA}}
    RSA.generate(bits=3072, e=65537)  # Noncompliant {{(PrivateKey) RSA}}
    DSA.generate(2048)  # Noncompliant {{(PrivateKey) DSA}}
    ElGamal.generate(1024, get_random_bytes)  # Noncompliant {{(PrivateKey) ElGamal}}
    ECC.generate(curve="P-256")  # Noncompliant {{(PrivateKey) EC-secp256r1}}
    ECC.generate(curve="secp384r1")  # Noncompliant {{(PrivateKey) EC-secp384r1}}
    ECC.generate(curve="Ed25519")  # Noncompliant {{(PrivateKey) Ed25519}}
    ECC.generate(curve="Curve25519")  # Noncompliant {{(PrivateKey) EC-Curve25519}}
    RSA.import_key(pem)  # Noncompliant {{(PublicKeyEncryption) RSA}}
    RSA.importKey(pem)  # Noncompliant {{(PublicKeyEncryption) RSA}}
    RSA.construct((n, e))  # Noncompliant {{(PublicKeyEncryption) RSA}}
    DSA.import_key(pem)  # Noncompliant {{(Signature) DSA}}
    ECC.import_key(pem)  # Noncompliant {{(PublicKeyEncryption) EC}}
    ECC.construct(curve="P-521", d=n)  # Noncompliant {{(PublicKeyEncryption) EC-secp521r1}}
    ElGamal.construct((n, e, e))  # Noncompliant {{(PublicKeyEncryption) ElGamal}}
