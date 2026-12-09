/*
 * Sonar Cryptography Plugin
 * Copyright (C) 2024 PQCA
 *
 * Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to you under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package com.ibm.plugin.translation.translator.pycryptodome;

import com.ibm.engine.model.Algorithm;
import com.ibm.engine.model.IValue;
import com.ibm.engine.model.KeyAction;
import com.ibm.engine.model.KeySize;
import com.ibm.engine.model.Mode;
import com.ibm.engine.model.ValueAction;
import com.ibm.engine.model.context.CipherContext;
import com.ibm.engine.model.context.DetectionContext;
import com.ibm.engine.model.context.DigestContext;
import com.ibm.engine.model.context.KeyAgreementContext;
import com.ibm.engine.model.context.KeyDerivationFunctionContext;
import com.ibm.engine.model.context.MacContext;
import com.ibm.engine.model.context.PRNGContext;
import com.ibm.engine.model.context.PrivateKeyContext;
import com.ibm.engine.model.context.ProtocolContext;
import com.ibm.engine.model.context.PublicKeyContext;
import com.ibm.engine.model.context.SignatureContext;
import com.ibm.mapper.model.EllipticCurveAlgorithm;
import com.ibm.mapper.model.ExtendableOutputFunction;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.KeyLength;
import com.ibm.mapper.model.Mac;
import com.ibm.mapper.model.ParameterSetIdentifier;
import com.ibm.mapper.model.PrivateKey;
import com.ibm.mapper.model.PublicKeyEncryption;
import com.ibm.mapper.model.Signature;
import com.ibm.mapper.model.Unknown;
import com.ibm.mapper.model.algorithms.AES;
import com.ibm.mapper.model.algorithms.Bcrypt;
import com.ibm.mapper.model.algorithms.Blowfish;
import com.ibm.mapper.model.algorithms.CMAC;
import com.ibm.mapper.model.algorithms.ChaCha20;
import com.ibm.mapper.model.algorithms.ChaCha20Poly1305;
import com.ibm.mapper.model.algorithms.DES;
import com.ibm.mapper.model.algorithms.DSA;
import com.ibm.mapper.model.algorithms.ECDH;
import com.ibm.mapper.model.algorithms.Ed25519;
import com.ibm.mapper.model.algorithms.Ed448;
import com.ibm.mapper.model.algorithms.EdDSA;
import com.ibm.mapper.model.algorithms.ElGamal;
import com.ibm.mapper.model.algorithms.HKDF;
import com.ibm.mapper.model.algorithms.HMAC;
import com.ibm.mapper.model.algorithms.KDFCounter;
import com.ibm.mapper.model.algorithms.KMAC;
import com.ibm.mapper.model.algorithms.KangarooTwelve;
import com.ibm.mapper.model.algorithms.Keccak;
import com.ibm.mapper.model.algorithms.MD2;
import com.ibm.mapper.model.algorithms.MD4;
import com.ibm.mapper.model.algorithms.MD5;
import com.ibm.mapper.model.algorithms.PBKDF1;
import com.ibm.mapper.model.algorithms.PBKDF2;
import com.ibm.mapper.model.algorithms.PRNG;
import com.ibm.mapper.model.algorithms.Poly1305;
import com.ibm.mapper.model.algorithms.RC2;
import com.ibm.mapper.model.algorithms.RC4;
import com.ibm.mapper.model.algorithms.RIPEMD;
import com.ibm.mapper.model.algorithms.RSA;
import com.ibm.mapper.model.algorithms.RSAssaPSS;
import com.ibm.mapper.model.algorithms.SHA;
import com.ibm.mapper.model.algorithms.SHA2;
import com.ibm.mapper.model.algorithms.SHA3;
import com.ibm.mapper.model.algorithms.Salsa20;
import com.ibm.mapper.model.algorithms.Scrypt;
import com.ibm.mapper.model.algorithms.TripleDES;
import com.ibm.mapper.model.algorithms.TupleHash;
import com.ibm.mapper.model.algorithms.blake.BLAKE2b;
import com.ibm.mapper.model.algorithms.blake.BLAKE2s;
import com.ibm.mapper.model.algorithms.cast.CAST128;
import com.ibm.mapper.model.algorithms.shake.CSHAKE;
import com.ibm.mapper.model.algorithms.shake.SHAKE;
import com.ibm.mapper.model.curves.Curve25519;
import com.ibm.mapper.model.curves.Curve448;
import com.ibm.mapper.model.curves.Secp192r1;
import com.ibm.mapper.model.curves.Secp224r1;
import com.ibm.mapper.model.curves.Secp256r1;
import com.ibm.mapper.model.curves.Secp384r1;
import com.ibm.mapper.model.curves.Secp521r1;
import com.ibm.mapper.model.functionality.Digest;
import com.ibm.mapper.model.functionality.KeyDerivation;
import com.ibm.mapper.model.functionality.KeyGeneration;
import com.ibm.mapper.model.mode.CBC;
import com.ibm.mapper.model.mode.CCM;
import com.ibm.mapper.model.mode.CFB;
import com.ibm.mapper.model.mode.CTR;
import com.ibm.mapper.model.mode.EAX;
import com.ibm.mapper.model.mode.ECB;
import com.ibm.mapper.model.mode.GCM;
import com.ibm.mapper.model.mode.KW;
import com.ibm.mapper.model.mode.KWP;
import com.ibm.mapper.model.mode.OCB;
import com.ibm.mapper.model.mode.OFB;
import com.ibm.mapper.model.mode.SIV;
import com.ibm.mapper.model.padding.OAEP;
import com.ibm.mapper.model.padding.PKCS1;
import com.ibm.mapper.utils.DetectionLocation;
import java.util.Locale;
import java.util.Optional;
import javax.annotation.Nonnull;
import org.sonar.plugins.python.api.tree.Tree;

/**
 * Translates the findings of the PyCryptodome rules ({@code com.ibm.plugin.rules.detection
 * .pycryptodome}). Each rule reports the module or function name as a {@link ValueAction} (or a
 * {@link KeyAction} for key generation) and, below it, the algorithm parameters it could resolve:
 * the cipher mode, the digest of HMAC/KDFs/OAEP, the cipher of CMAC/Poly1305, the RSA/DSA key size.
 * Library defaults (HMAC-MD5, PBKDF2-SHA1, OAEP-SHA1) are only added when the call does not pass
 * the parameter, so a detected parameter never competes with a default.
 */
@SuppressWarnings("java:S1301")
public final class PycryptodomeTranslator {

    @Nonnull
    public Optional<INode> translate(
            @Nonnull IValue<Tree> value,
            @Nonnull DetectionContext context,
            @Nonnull DetectionLocation location) {
        if (context.is(CipherContext.class)) {
            return cipher(value, context, location);
        } else if (context.is(DigestContext.class)) {
            return digest(value, location)
                    .map(hash -> {
                        hash.put(new Digest(location));
                        return hash;
                    });
        } else if (context.is(MacContext.class)) {
            return mac(value, context, location);
        } else if (context.is(PrivateKeyContext.class)) {
            return generatedKey(value, context, location);
        } else if (context.is(PublicKeyContext.class)) {
            return loadedKey(value, context, location);
        } else if (context.is(SignatureContext.class)) {
            return signature(value, location);
        } else if (context.is(KeyDerivationFunctionContext.class)) {
            return kdf(value, location);
        } else if (context.is(KeyAgreementContext.class)) {
            return value instanceof ValueAction<Tree>
                    ? Optional.of(new ECDH(location))
                    : Optional.empty();
        } else if (context.is(ProtocolContext.class)) {
            return protocol(value, location);
        } else if (context.is(PRNGContext.class)) {
            return value instanceof ValueAction<Tree>
                    ? Optional.of(new PRNG(location))
                    : Optional.empty();
        }
        return Optional.empty();
    }

    /*
     * Crypto.Cipher
     */

    @Nonnull
    private static Optional<INode> cipher(
            @Nonnull IValue<Tree> value,
            @Nonnull DetectionContext context,
            @Nonnull DetectionLocation location) {
        if (value instanceof Mode<Tree> mode) {
            return mode(mode.asString(), location);
        } else if (value instanceof Algorithm<Tree> hash) {
            // hashAlgo of PKCS1_OAEP
            return digestByName(hash.asString(), location);
        } else if (!(value instanceof ValueAction<Tree>)) {
            return Optional.empty();
        }
        final INode cipher =
                switch (value.asString()) {
                    case "AES" -> new AES(location);
                    case "DES" -> new DES(location);
                    case "DES3" -> new TripleDES(location);
                    case "ARC2" -> new RC2(location);
                    case "Blowfish" -> new Blowfish(location);
                    case "CAST" -> new CAST128(location);
                    case "ARC4" -> new RC4(location);
                    case "ChaCha20" -> new ChaCha20(location);
                    case "Salsa20" -> new Salsa20(location);
                    case "ChaCha20_Poly1305" -> new ChaCha20Poly1305(location);
                    case "PKCS1_OAEP" -> {
                        final RSA rsa = new RSA(location);
                        rsa.put(new OAEP(location));
                        // hashAlgo=None means SHA-1
                        if (!PycryptodomeCallArguments.has(value.getLocation(), "hashAlgo", 1)) {
                            rsa.put(new SHA(location));
                        }
                        yield rsa;
                    }
                    case "PKCS1_v1_5" -> {
                        final RSA rsa = new RSA(location);
                        rsa.put(new PKCS1(location));
                        yield rsa;
                    }
                    default -> null;
                };
        return Optional.ofNullable(cipher);
    }

    @Nonnull
    private static Optional<INode> mode(@Nonnull String mode, @Nonnull DetectionLocation location) {
        final INode node =
                switch (mode.toUpperCase(Locale.ROOT).replace("MODE_", "")) {
                    case "ECB" -> new ECB(location);
                    case "CBC" -> new CBC(location);
                    // MODE_OPENPGP is the CFB variant of RFC 4880
                    case "CFB", "OPENPGP" -> new CFB(location);
                    case "OFB" -> new OFB(location);
                    case "CTR" -> new CTR(location);
                    case "CCM" -> new CCM(location);
                    case "EAX" -> new EAX(location);
                    case "SIV" -> new SIV(location);
                    case "GCM" -> new GCM(location);
                    case "OCB" -> new OCB(location);
                    case "KW" -> new KW(location);
                    case "KWP" -> new KWP(location);
                    default -> null;
                };
        return Optional.ofNullable(node);
    }

    /*
     * Crypto.Hash
     */

    @Nonnull
    private static Optional<INode> digest(
            @Nonnull IValue<Tree> value, @Nonnull DetectionLocation location) {
        if (!(value instanceof ValueAction<Tree>)) {
            return Optional.empty();
        }
        if (value.asString().equals("SHA512")) {
            // SHA512.new(data=None, truncate=None) with truncate "224" or "256"
            final Optional<String> truncate =
                    PycryptodomeCallArguments.string(value.getLocation(), "truncate", 1);
            if (truncate.isPresent()) {
                return switch (truncate.get()) {
                    case "224" -> Optional.of(new SHA2(224, new SHA2(512, location), location));
                    case "256" -> Optional.of(new SHA2(256, new SHA2(512, location), location));
                    default -> Optional.of(new SHA2(512, location));
                };
            }
        }
        return digestByName(value.asString(), location);
    }

    /**
     * Maps the name of a {@code Crypto.Hash} module, as reported by a hash rule or passed as {@code
     * digestmod}/{@code hashAlgo}/{@code hmac_hash_module}/{@code hashmod}, to its node.
     */
    @Nonnull
    private static Optional<INode> digestByName(
            @Nonnull String name, @Nonnull DetectionLocation location) {
        final INode node =
                switch (name.toUpperCase(Locale.ROOT)) {
                    case "MD2" -> new MD2(location);
                    case "MD4" -> new MD4(location);
                    case "MD5" -> new MD5(location);
                    case "SHA", "SHA1" -> new SHA(location);
                    case "SHA224" -> new SHA2(224, location);
                    case "SHA256" -> new SHA2(256, location);
                    case "SHA384" -> new SHA2(384, location);
                    case "SHA512" -> new SHA2(512, location);
                    case "SHA3_224" -> new SHA3(224, location);
                    case "SHA3_256" -> new SHA3(256, location);
                    case "SHA3_384" -> new SHA3(384, location);
                    case "SHA3_512" -> new SHA3(512, location);
                    case "SHAKE128" -> new SHAKE(128, location);
                    case "SHAKE256" -> new SHAKE(256, location);
                    case "CSHAKE128" -> new CSHAKE(128, location);
                    case "CSHAKE256" -> new CSHAKE(256, location);
                    // TurboSHAKE (RFC 9861) has no model class yet
                    case "TURBOSHAKE128" ->
                            new com.ibm.mapper.model.Algorithm(
                                    "TurboSHAKE128", ExtendableOutputFunction.class, location);
                    case "TURBOSHAKE256" ->
                            new com.ibm.mapper.model.Algorithm(
                                    "TurboSHAKE256", ExtendableOutputFunction.class, location);
                    case "KANGAROOTWELVE" -> new KangarooTwelve(location);
                    case "TUPLEHASH128" -> tupleHash(128, location);
                    case "TUPLEHASH256" -> tupleHash(256, location);
                    case "KECCAK" -> new Keccak(location);
                    case "BLAKE2B" -> new BLAKE2b(false, location);
                    case "BLAKE2S" -> new BLAKE2s(false, location);
                    case "RIPEMD", "RIPEMD160" -> new RIPEMD(160, location);
                    default -> null;
                };
        return Optional.ofNullable(node);
    }

    @Nonnull
    private static INode tupleHash(int securityLevel, @Nonnull DetectionLocation location) {
        final TupleHash tupleHash = new TupleHash(location);
        tupleHash.put(new ParameterSetIdentifier(String.valueOf(securityLevel), location));
        return tupleHash;
    }

    /*
     * MACs of Crypto.Hash
     */

    @Nonnull
    private static Optional<INode> mac(
            @Nonnull IValue<Tree> value,
            @Nonnull DetectionContext context,
            @Nonnull DetectionLocation location) {
        if (value instanceof Algorithm<Tree> parameter) {
            // digestmod of HMAC takes only hash modules, ciphermod/cipher of CMAC/Poly1305 only
            // ciphers: a digestmod resolved from a table that also lists ciphers (impacket's
            // ALGORITHMS_DATA) must not turn AES or DES3 into the HMAC's digest
            return context.get("kind")
                    .flatMap(kind ->
                            "hmac".equals(kind)
                                    ? digestByName(parameter.asString(), location)
                                    : macCipher(parameter.asString(), location));
        } else if (!(value instanceof ValueAction<Tree>)) {
            return Optional.empty();
        }
        final INode mac =
                switch (value.asString()) {
                    case "HMAC" -> {
                        final HMAC hmac = new HMAC(location);
                        // digestmod=None means MD5
                        if (!PycryptodomeCallArguments.has(value.getLocation(), "digestmod", 2)) {
                            hmac.put(new MD5(location));
                        }
                        yield hmac;
                    }
                    case "CMAC" -> new CMAC(location);
                    case "Poly1305" -> new Poly1305(Mac.class, new Poly1305(location));
                    case "KMAC128" -> new KMAC(128, location);
                    case "KMAC256" -> new KMAC(256, location);
                    default -> null;
                };
        return Optional.ofNullable(mac);
    }

    @Nonnull
    private static Optional<INode> macCipher(
            @Nonnull String name, @Nonnull DetectionLocation location) {
        final INode node =
                switch (name) {
                    case "AES" -> new AES(location);
                    case "DES" -> new DES(location);
                    case "DES3" -> new TripleDES(location);
                    case "ARC2" -> new RC2(location);
                    case "Blowfish" -> new Blowfish(location);
                    case "CAST" -> new CAST128(location);
                    case "ChaCha20" -> new ChaCha20(location);
                    default -> null;
                };
        return Optional.ofNullable(node);
    }

    /*
     * Crypto.PublicKey
     */

    @Nonnull
    private static Optional<INode> generatedKey(
            @Nonnull IValue<Tree> value,
            @Nonnull DetectionContext context,
            @Nonnull DetectionLocation location) {
        if (value instanceof KeySize<Tree> keySize) {
            return Optional.of(new KeyLength(keySize.getValue(), location));
        } else if (!(value instanceof KeyAction<Tree>)) {
            return Optional.empty();
        }
        return context.get("algorithm")
                .flatMap(algorithm -> keyAlgorithm(algorithm, value.getLocation(), location))
                .map(algorithm -> {
                    final PrivateKey privateKey =
                            algorithm instanceof Signature signature
                                            && !(algorithm instanceof PublicKeyEncryption)
                                    ? new PrivateKey(signature)
                                    : new PrivateKey((PublicKeyEncryption) algorithm);
                    privateKey.put(new KeyGeneration(location));
                    return privateKey;
                });
    }

    @Nonnull
    private static Optional<INode> loadedKey(
            @Nonnull IValue<Tree> value,
            @Nonnull DetectionContext context,
            @Nonnull DetectionLocation location) {
        if (!(value instanceof ValueAction<Tree>)) {
            return Optional.empty();
        }
        return context.get("algorithm")
                .flatMap(algorithm -> keyAlgorithm(algorithm, value.getLocation(), location))
                .map(INode.class::cast);
    }

    /** The key's algorithm; for ECC it depends on the {@code curve} argument, when there is one. */
    @Nonnull
    private static Optional<com.ibm.mapper.model.Algorithm> keyAlgorithm(
            @Nonnull String algorithm, @Nonnull Tree call, @Nonnull DetectionLocation location) {
        return Optional.ofNullable(
                switch (algorithm) {
                    case "RSA" -> new RSA(location);
                    case "DSA" -> new DSA(location);
                    case "ElGamal" -> new ElGamal(location);
                    case "ECC" ->
                            PycryptodomeCallArguments.string(call, "curve", -1)
                                    .map(curve -> eccAlgorithm(curve, location))
                                    .orElseGet(() -> new EllipticCurveAlgorithm(location));
                    default -> null;
                });
    }

    /** Maps a PyCryptodome curve name ({@code "P-256"}, {@code "prime256v1"}, ...) */
    @Nonnull
    private static com.ibm.mapper.model.Algorithm eccAlgorithm(
            @Nonnull String curve, @Nonnull DetectionLocation location) {
        final String name =
                curve.toLowerCase(Locale.ROOT).replace("nist", "").replace("-", "").trim();
        return switch (name) {
            case "p192", "prime192v1", "secp192r1" ->
                    new EllipticCurveAlgorithm(new Secp192r1(location));
            case "p224", "secp224r1" -> new EllipticCurveAlgorithm(new Secp224r1(location));
            case "p256", "prime256v1", "secp256r1" ->
                    new EllipticCurveAlgorithm(new Secp256r1(location));
            case "p384", "prime384v1", "secp384r1" ->
                    new EllipticCurveAlgorithm(new Secp384r1(location));
            case "p521", "prime521v1", "secp521r1" ->
                    new EllipticCurveAlgorithm(new Secp521r1(location));
            case "ed25519" -> new Ed25519(location);
            case "ed448" -> new Ed448(location);
            case "curve25519", "x25519" -> new EllipticCurveAlgorithm(new Curve25519(location));
            case "curve448", "x448" -> new EllipticCurveAlgorithm(new Curve448(location));
            default -> new EllipticCurveAlgorithm(location);
        };
    }

    /*
     * Crypto.Signature
     */

    @Nonnull
    private static Optional<INode> signature(
            @Nonnull IValue<Tree> value, @Nonnull DetectionLocation location) {
        if (!(value instanceof ValueAction<Tree>)) {
            return Optional.empty();
        }
        final INode node =
                switch (value.asString()) {
                    case "pkcs1_15", "PKCS1_v1_5" -> new RSA(Signature.class, new RSA(location));
                    case "pss", "PKCS1_PSS" -> new RSAssaPSS(location);
                    // DSS (FIPS 186) signs with a DSA or an ECC key (ECDSA); the key type is not
                    // known here, so the scheme is reported under its standard's name
                    case "DSS" ->
                            new com.ibm.mapper.model.Algorithm("DSS", Signature.class, location);
                    case "eddsa" -> new EdDSA(location);
                    default -> null;
                };
        return Optional.ofNullable(node);
    }

    /*
     * Crypto.Protocol
     */

    @Nonnull
    private static Optional<INode> kdf(
            @Nonnull IValue<Tree> value, @Nonnull DetectionLocation location) {
        if (value instanceof Algorithm<Tree> hash) {
            return digestByName(hash.asString(), location);
        } else if (!(value instanceof ValueAction<Tree>)) {
            return Optional.empty();
        }
        final Tree call = value.getLocation();
        final INode kdf =
                switch (value.asString()) {
                    case "PBKDF1" -> {
                        final PBKDF1 pbkdf1 = new PBKDF1(location);
                        // hashAlgo=None means SHA-1
                        if (!PycryptodomeCallArguments.has(call, "hashAlgo", 4)) {
                            pbkdf1.put(new SHA(location));
                        }
                        yield pbkdf1;
                    }
                    case "PBKDF2" -> {
                        final PBKDF2 pbkdf2 = new PBKDF2(location);
                        // neither prf nor hmac_hash_module means HMAC-SHA1
                        if (!PycryptodomeCallArguments.has(call, "prf", 4)
                                && !PycryptodomeCallArguments.has(call, "hmac_hash_module", 5)) {
                            pbkdf2.put(new SHA(location));
                        }
                        yield pbkdf2;
                    }
                    case "HKDF" -> new HKDF(location);
                    case "scrypt" -> new Scrypt(location);
                    // bcrypt(password, cost, salt=None); bcrypt_check(password, bcrypt_hash)
                    case "bcrypt" ->
                            PycryptodomeCallArguments.integer(call, "cost", 1)
                                    .map(cost -> new Bcrypt(cost, location))
                                    .orElseGet(() -> new Bcrypt(location));
                    case "bcrypt_check" -> new Bcrypt(location);
                    case "SP800_108_Counter" -> new KDFCounter(location);
                    default -> null;
                };
        if (kdf == null) {
            return Optional.empty();
        }
        kdf.put(new KeyDerivation(location));
        return Optional.of(kdf);
    }

    @Nonnull
    private static Optional<INode> protocol(
            @Nonnull IValue<Tree> value, @Nonnull DetectionLocation location) {
        if (value instanceof Algorithm<Tree> aead) {
            // aead_id of HPKE.new: HPKE.AEAD.AES128_GCM, AES256_GCM or CHACHA20_POLY1305
            return Optional.ofNullable(
                    switch (aead.asString().toUpperCase(Locale.ROOT)) {
                        case "AES128_GCM" -> new AES(128, new GCM(location), location);
                        case "AES256_GCM" -> new AES(256, new GCM(location), location);
                        case "CHACHA20_POLY1305" -> new ChaCha20Poly1305(location);
                        default -> null;
                    });
        } else if (!(value instanceof ValueAction<Tree>)) {
            return Optional.empty();
        }
        return Optional.ofNullable(
                switch (value.asString()) {
                    // HPKE (RFC 9180) and Shamir's secret sharing have no model class yet
                    case "HPKE" ->
                            new com.ibm.mapper.model.Algorithm(
                                    "HPKE", PublicKeyEncryption.class, location);
                    case "Shamir" ->
                            new com.ibm.mapper.model.Algorithm("Shamir", Unknown.class, location);
                    default -> null;
                });
    }
}
