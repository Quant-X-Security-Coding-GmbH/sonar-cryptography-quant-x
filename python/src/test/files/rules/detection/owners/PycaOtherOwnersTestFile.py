from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from OpenSSL import crypto

try:
    from cryptography.hazmat.primitives.asymmetric import mlkem
except ImportError:
    mlkem = None


def other_owners():
    # same method names as pyca rules, but on classes the rules are not about
    mlkem.MLKEM768PrivateKey.generate()
    pkey = crypto.PKey()
    pkey.generate_key(crypto.TYPE_RSA, 2048)


def pyca_owners():
    X25519PrivateKey.generate()  # Noncompliant {{(KeyAgreement) x25519}}
    Fernet.generate_key()  # Noncompliant {{(SecretKey) Fernet}}
