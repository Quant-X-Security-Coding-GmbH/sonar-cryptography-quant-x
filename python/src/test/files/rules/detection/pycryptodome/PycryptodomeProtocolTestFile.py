from Crypto.Protocol.KDF import PBKDF1, PBKDF2, HKDF, scrypt, bcrypt, bcrypt_check
from Crypto.Protocol.KDF import SP800_108_Counter
from Crypto.Protocol import DH, HPKE
from Crypto.Protocol.SecretSharing import Shamir
from Crypto.Hash import SHA256, SHA512, MD5


def kdfs(password, salt, master, key, prf, priv, pub):
    PBKDF1(password, salt, 16)  # Noncompliant {{(PasswordBasedKeyDerivationFunction) PBKDF1-SHA-1}}
    PBKDF1(password, salt, 16, 1000, MD5)  # Noncompliant {{(PasswordBasedKeyDerivationFunction) PBKDF1-MD5}}
    PBKDF2(password, salt)  # Noncompliant {{(PasswordBasedKeyDerivationFunction) PBKDF2-SHA-1}}
    PBKDF2(password, salt, 32, count=100000, hmac_hash_module=SHA512)  # Noncompliant {{(PasswordBasedKeyDerivationFunction) PBKDF2-SHA-512}}
    PBKDF2(password, salt, 32, prf=prf)  # Noncompliant {{(PasswordBasedKeyDerivationFunction) PBKDF2}}
    HKDF(master, 32, salt, SHA256)  # Noncompliant {{(KeyDerivationFunction) HKDF-SHA-256}}
    scrypt(password, salt, 32, N=2**14, r=8, p=1)  # Noncompliant {{(PasswordBasedKeyDerivationFunction) scrypt}}
    bcrypt(password, 12)  # Noncompliant {{(PasswordBasedKeyDerivationFunction) bcrypt-12}}
    bcrypt_check(password, b"hash")  # Noncompliant {{(PasswordBasedKeyDerivationFunction) bcrypt}}
    SP800_108_Counter(master, 32, prf)  # Noncompliant {{(KeyDerivationFunction) SP800_108_CounterKDF}}
    DH.key_agreement(static_priv=priv, static_pub=pub, kdf=prf)  # Noncompliant {{(KeyAgreement) ECDH}}
    HPKE.new(receiver_key=pub, aead_id=HPKE.AEAD.AES256_GCM)  # Noncompliant {{(PublicKeyEncryption) HPKE}}
    Shamir.split(2, 5, key)  # Noncompliant {{(Unknown) Shamir}}
    Shamir.combine([])  # Noncompliant {{(Unknown) Shamir}}
    bcrypt(password, cost=14)  # Noncompliant {{(PasswordBasedKeyDerivationFunction) bcrypt-14}}
    rounds = 10
    bcrypt(password, rounds)  # Noncompliant {{(PasswordBasedKeyDerivationFunction) bcrypt-10}}
