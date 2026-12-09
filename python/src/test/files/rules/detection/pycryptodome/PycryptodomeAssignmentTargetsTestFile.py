from Crypto.Hash import MD5, SHA1, SHA256


class Holder:
    def __init__(self, data):
        self.digest = SHA1.new(data)  # Noncompliant {{(MessageDigest) SHA-1}}


def assignment_targets(data, table):
    first, second = SHA256.new(data)  # Noncompliant {{(MessageDigest) SHA-256}}
    [third] = MD5.new(data)  # Noncompliant {{(MessageDigest) MD5}}
    table["md5"] = MD5.new(data)  # Noncompliant {{(MessageDigest) MD5}}
    head, *rest = SHA1.new(data)  # Noncompliant {{(MessageDigest) SHA-1}}
    return first, second, third, head, rest
