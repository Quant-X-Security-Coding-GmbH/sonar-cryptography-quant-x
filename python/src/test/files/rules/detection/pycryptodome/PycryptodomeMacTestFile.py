from Crypto.Hash import HMAC, CMAC, Poly1305, KMAC128, KMAC256, SHA256, SHA3_512
from Crypto.Cipher import AES, ChaCha20


def macs(key, data):
    HMAC.new(key)  # Noncompliant {{(Mac) HMAC-MD5}}
    HMAC.new(key, digestmod=SHA256)  # Noncompliant {{(Mac) HMAC-SHA-256}}
    HMAC.new(key, data, SHA3_512)  # Noncompliant {{(Mac) HMAC-SHA3-512}}
    CMAC.new(key, ciphermod=AES)  # Noncompliant {{(Mac) CMAC-AES}}
    Poly1305.new(key=key, cipher=AES)  # Noncompliant {{(Mac) Poly1305}}
    Poly1305.new(key=key, cipher=ChaCha20)  # Noncompliant {{(Mac) Poly1305}}
    KMAC128.new(key=key, mac_len=32)  # Noncompliant {{(Mac) KMAC128}}
    KMAC256.new(key=key, mac_len=64)  # Noncompliant {{(Mac) KMAC256}}




# like impacket's DPAPI table: hash and cipher modules side by side
ALGORITHMS = {
    1: (160, SHA256, None),
    2: (256, AES, AES.MODE_CBC),
}


class Blob:
    def table_digest(self, key):
        HMAC.new(key, digestmod=ALGORITHMS[self["HashAlgo"]][1])  # Noncompliant {{(Mac) HMAC-SHA-256}}
