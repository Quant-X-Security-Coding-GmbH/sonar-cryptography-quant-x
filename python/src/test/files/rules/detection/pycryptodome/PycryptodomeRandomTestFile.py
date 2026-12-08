from Crypto.Random import get_random_bytes
from Crypto.Random import random
import Crypto.Random


def randomness():
    get_random_bytes(16)  # Noncompliant {{(PseudorandomNumberGenerator) PRNG}}
    Crypto.Random.new()  # Noncompliant {{(PseudorandomNumberGenerator) PRNG}}
    random.getrandbits(128)  # Noncompliant {{(PseudorandomNumberGenerator) PRNG}}
    random.randint(1, 6)  # Noncompliant {{(PseudorandomNumberGenerator) PRNG}}


def not_pycryptodome(unknown, items, key):
    # receivers of unknown type: generic method names alone must not match
    unknown.split(":")
    unknown.new(key)
    unknown.generate(2048)
    unknown.key_agreement(key)
    # the standard library's random module is not Crypto.Random.random
    import random
    random.choice(items)
    random.randint(1, 6)
