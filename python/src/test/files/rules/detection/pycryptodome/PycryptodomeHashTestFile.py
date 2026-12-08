from Crypto.Hash import MD2, MD4, MD5, SHA1, SHA224, SHA256, SHA384, SHA512
from Crypto.Hash import SHA3_224, SHA3_256, SHA3_384, SHA3_512, SHAKE128, SHAKE256
from Crypto.Hash import cSHAKE128, cSHAKE256, TurboSHAKE128, TurboSHAKE256
from Crypto.Hash import KangarooTwelve, TupleHash128, TupleHash256, keccak
from Crypto.Hash import BLAKE2b, BLAKE2s, RIPEMD160
from Cryptodome.Hash import SHA256 as SHA256x


def hashes(data):
    MD2.new(data)  # Noncompliant {{(MessageDigest) MD2}}
    MD4.new(data)  # Noncompliant {{(MessageDigest) MD4}}
    MD5.new(data)  # Noncompliant {{(MessageDigest) MD5}}
    SHA1.new(data)  # Noncompliant {{(MessageDigest) SHA-1}}
    SHA224.new(data)  # Noncompliant {{(MessageDigest) SHA-224}}
    SHA256.new(data)  # Noncompliant {{(MessageDigest) SHA-256}}
    SHA384.new(data)  # Noncompliant {{(MessageDigest) SHA-384}}
    SHA512.new(data)  # Noncompliant {{(MessageDigest) SHA-512}}
    SHA512.new(data, truncate="224")  # Noncompliant {{(MessageDigest) SHA-512/224}}
    SHA512.new(truncate="256")  # Noncompliant {{(MessageDigest) SHA-512/256}}
    SHA3_224.new(data)  # Noncompliant {{(MessageDigest) SHA3-224}}
    SHA3_256.new(data)  # Noncompliant {{(MessageDigest) SHA3-256}}
    SHA3_384.new(data)  # Noncompliant {{(MessageDigest) SHA3-384}}
    SHA3_512.new(data)  # Noncompliant {{(MessageDigest) SHA3-512}}
    SHAKE128.new(data)  # Noncompliant {{(ExtendableOutputFunction) SHAKE128}}
    SHAKE256.new(data)  # Noncompliant {{(ExtendableOutputFunction) SHAKE256}}
    cSHAKE128.new(data)  # Noncompliant {{(ExtendableOutputFunction) cSHAKE128}}
    cSHAKE256.new(data)  # Noncompliant {{(ExtendableOutputFunction) cSHAKE256}}
    TurboSHAKE128.new(data)  # Noncompliant {{(ExtendableOutputFunction) TurboSHAKE128}}
    TurboSHAKE256.new(data)  # Noncompliant {{(ExtendableOutputFunction) TurboSHAKE256}}
    KangarooTwelve.new(data)  # Noncompliant {{(MessageDigest) KangarooTwelve}}
    TupleHash128.new()  # Noncompliant {{(ExtendableOutputFunction) TupleHash}}
    TupleHash256.new()  # Noncompliant {{(ExtendableOutputFunction) TupleHash}}
    keccak.new(digest_bits=256)  # Noncompliant {{(MessageDigest) Keccak}}
    BLAKE2b.new(digest_bits=512)  # Noncompliant {{(MessageDigest) BLAKE2b}}
    BLAKE2s.new(digest_bits=256)  # Noncompliant {{(MessageDigest) BLAKE2s}}
    RIPEMD160.new(data)  # Noncompliant {{(MessageDigest) RIPEMD-160}}
    SHA256x.new(data)  # Noncompliant {{(MessageDigest) SHA-256}}


def not_pycryptodome(data):
    import hashlib
    hashlib.sha256(data)
