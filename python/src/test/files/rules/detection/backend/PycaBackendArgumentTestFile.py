from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import cmac, hashes, hmac
from cryptography.hazmat.primitives.asymmetric import dh, dsa, ec, rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.concatkdf import ConcatKDFHash, ConcatKDFHMAC
from cryptography.hazmat.primitives.kdf.hkdf import HKDF, HKDFExpand
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from cryptography.hazmat.primitives.kdf.x963kdf import X963KDF


# cryptography < 3.1 required a trailing backend argument; old code still passes it
def legacy_backend_argument(key, iv, salt, mode, curve):
    backend = default_backend()
    ec.generate_private_key(ec.SECP384R1(), backend)  # Noncompliant {{(PrivateKey) EC-secp384r1}}
    ec.generate_private_key(ec.SECP384R1(), backend=default_backend())  # Noncompliant {{(PrivateKey) EC-secp384r1}}
    ec.generate_private_key(curve, default_backend())  # curve unknown here: not reported
    ec.derive_private_key(1234, ec.SECP256R1(), backend)  # Noncompliant {{(PrivateKey) EC-secp256r1}}
    rsa.generate_private_key(65537, 2048, backend)  # Noncompliant {{(PrivateKey) RSA}}
    dsa.generate_private_key(2048, backend)  # Noncompliant {{(PrivateKey) DSA}}
    parameters = dh.generate_parameters(2, 2048, backend)
    parameters.generate_private_key()  # Noncompliant {{(PrivateKey) FFDH}}
    Cipher(algorithms.AES(key), modes.CBC(iv), backend)  # Noncompliant {{(BlockCipher) AES-CBC}}
    Cipher(algorithms.AES(key), mode(iv), backend=default_backend())  # Noncompliant {{(BlockCipher) AES}}
    Cipher(algorithms.ChaCha20(key, iv), None, backend)  # Noncompliant {{(StreamCipher) ChaCha20}}
    hmac.HMAC(key, hashes.SHA256(), backend)  # Noncompliant {{(Mac) HMAC-SHA-256}}
    cmac.CMAC(algorithms.AES(key), backend)  # Noncompliant {{(Mac) CMAC-AES}}
    PBKDF2HMAC(hashes.SHA256(), 32, salt, 100000, backend)  # Noncompliant {{(PasswordBasedKeyDerivationFunction) PBKDF2-SHA-256}}
    HKDF(hashes.SHA256(), 32, salt, None, backend)  # Noncompliant {{(KeyDerivationFunction) HKDF-SHA-256}}
    HKDFExpand(hashes.SHA256(), 32, None, backend)  # Noncompliant {{(KeyDerivationFunction) HKDF-SHA-256}}
    Scrypt(salt, 32, 2**14, 8, 1, backend)  # Noncompliant {{(PasswordBasedKeyDerivationFunction) scrypt}}
    ConcatKDFHash(hashes.SHA256(), 32, None, backend)  # Noncompliant {{(KeyDerivationFunction) ConcatenationKDF}}
    ConcatKDFHMAC(hashes.SHA256(), 32, salt, None, backend)  # Noncompliant {{(KeyDerivationFunction) ConcatenationKDF}}
    X963KDF(hashes.SHA256(), 32, None, backend)  # Noncompliant {{(KeyDerivationFunction) ANSI-KDF-X9.63}}


def current_api(key, iv, salt, mode):
    ec.generate_private_key(ec.SECP384R1())  # Noncompliant {{(PrivateKey) EC-secp384r1}}
    rsa.generate_private_key(65537, 2048)  # Noncompliant {{(PrivateKey) RSA}}
    Cipher(algorithms.AES(key), modes.CBC(iv))  # Noncompliant {{(BlockCipher) AES-CBC}}
    Cipher(algorithms.AES(key), mode(iv))  # Noncompliant {{(BlockCipher) AES}}
    Cipher(algorithms.ChaCha20(key, iv), None)  # Noncompliant {{(StreamCipher) ChaCha20}}
    PBKDF2HMAC(hashes.SHA256(), 32, salt, 100000)  # Noncompliant {{(PasswordBasedKeyDerivationFunction) PBKDF2-SHA-256}}
