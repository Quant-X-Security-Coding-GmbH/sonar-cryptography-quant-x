from Crypto.Signature import pkcs1_15, pss, DSS, eddsa, PKCS1_v1_5, PKCS1_PSS


def signatures(rsa_key, ecc_key, ed_key):
    pkcs1_15.new(rsa_key)  # Noncompliant {{(Signature) RSA-PKCS1-1.5}}
    PKCS1_v1_5.new(rsa_key)  # Noncompliant {{(Signature) RSA-PKCS1-1.5}}
    pss.new(rsa_key)  # Noncompliant {{(ProbabilisticSignatureScheme) RSA-PSS}}
    PKCS1_PSS.new(rsa_key)  # Noncompliant {{(ProbabilisticSignatureScheme) RSA-PSS}}
    DSS.new(ecc_key, "fips-186-3")  # Noncompliant {{(Signature) DSS}}
    eddsa.new(ed_key, "rfc8032")  # Noncompliant {{(Signature) EdDSA}}
