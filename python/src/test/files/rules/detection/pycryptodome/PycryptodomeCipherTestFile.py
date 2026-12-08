from Crypto.Cipher import AES, DES, DES3, ARC2, ARC4, Blowfish, CAST
from Crypto.Cipher import ChaCha20, ChaCha20_Poly1305, Salsa20, PKCS1_OAEP
from Crypto.Cipher import PKCS1_v1_5 as PKCS1_v1_5_Cipher
from Cryptodome.Cipher import AES as AESx
from Crypto.Hash import SHA256


def block_ciphers(key, iv, rsa_key):
    AES.new(key, AES.MODE_ECB)  # Noncompliant {{(BlockCipher) AES-ECB}}
    AES.new(key, AES.MODE_CBC, iv=iv)  # Noncompliant {{(BlockCipher) AES-CBC}}
    AES.new(key, AES.MODE_CFB, iv=iv, segment_size=8)  # Noncompliant {{(BlockCipher) AES-CFB}}
    AES.new(key, AES.MODE_OFB, iv=iv)  # Noncompliant {{(BlockCipher) AES-OFB}}
    AES.new(key, AES.MODE_CTR, nonce=b"")  # Noncompliant {{(BlockCipher) AES-CTR}}
    AES.new(key, AES.MODE_OPENPGP, iv=iv)  # Noncompliant {{(BlockCipher) AES-CFB}}
    AES.new(key, AES.MODE_CCM)  # Noncompliant {{(AuthenticatedEncryption) AES-CCM}}
    AES.new(key, AES.MODE_EAX)  # Noncompliant {{(BlockCipher) AES-EAX}}
    AES.new(key, AES.MODE_SIV)  # Noncompliant {{(BlockCipher) AES-SIV}}
    AES.new(key, AES.MODE_GCM)  # Noncompliant {{(AuthenticatedEncryption) AES-GCM}}
    AES.new(key, AES.MODE_OCB)  # Noncompliant {{(BlockCipher) AES-OCB}}
    AES.new(key, AES.MODE_KW)  # Noncompliant {{(BlockCipher) AES-WRAP}}
    AES.new(key, AES.MODE_KWP)  # Noncompliant {{(BlockCipher) AES-WRAP-PAD}}
    AES.new(key=key, mode=AES.MODE_GCM)  # Noncompliant {{(AuthenticatedEncryption) AES-GCM}}
    AESx.new(key, AESx.MODE_GCM)  # Noncompliant {{(AuthenticatedEncryption) AES-GCM}}
    DES.new(key, DES.MODE_CBC, iv)  # Noncompliant {{(BlockCipher) DES-56-CBC}}
    DES3.new(key, DES3.MODE_CBC, iv)  # Noncompliant {{(BlockCipher) 3DES-CBC}}
    ARC2.new(key, ARC2.MODE_ECB)  # Noncompliant {{(BlockCipher) RC2-ECB}}
    Blowfish.new(key, Blowfish.MODE_CBC, iv)  # Noncompliant {{(BlockCipher) Blowfish-CBC}}
    CAST.new(key, CAST.MODE_ECB)  # Noncompliant {{(BlockCipher) CAST5-ECB}}


def stream_and_rsa(key, nonce, rsa_key):
    ARC4.new(key)  # Noncompliant {{(StreamCipher) RC4}}
    ChaCha20.new(key=key, nonce=nonce)  # Noncompliant {{(StreamCipher) ChaCha20}}
    Salsa20.new(key=key)  # Noncompliant {{(StreamCipher) Salsa20}}
    ChaCha20_Poly1305.new(key=key)  # Noncompliant {{(AuthenticatedEncryption) ChaCha20-Poly1305}}
    PKCS1_OAEP.new(rsa_key)  # Noncompliant {{(PublicKeyEncryption) RSA-OAEP}}
    PKCS1_OAEP.new(rsa_key, hashAlgo=SHA256)  # Noncompliant {{(PublicKeyEncryption) RSA-OAEP}}
    PKCS1_v1_5_Cipher.new(rsa_key)  # Noncompliant {{(PublicKeyEncryption) RSA}}


def not_pycryptodome(key):
    # same module and method names, but not PyCryptodome: must not be reported
    from mylib.Cipher import AES as OtherAES
    OtherAES.new(key, OtherAES.MODE_GCM)
