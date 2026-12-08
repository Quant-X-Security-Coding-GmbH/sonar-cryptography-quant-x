/*
 * Sonar Cryptography Plugin
 * Copyright (C) 2026 PQCA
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
package com.ibm.plugin.translation.translator.spring;

import com.ibm.engine.model.IValue;
import com.ibm.engine.model.ValueAction;
import com.ibm.mapper.mapper.jca.JcaCipherMapper;
import com.ibm.mapper.mapper.jca.JcaMessageDigestMapper;
import com.ibm.mapper.mapper.jca.JcaPBKDFMapper;
import com.ibm.mapper.mapper.jca.JcaPRNGMapper;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.KeyLength;
import com.ibm.mapper.model.NumberOfIterations;
import com.ibm.mapper.model.SaltLength;
import com.ibm.mapper.model.TagLength;
import com.ibm.mapper.model.algorithms.Argon2;
import com.ibm.mapper.model.algorithms.Bcrypt;
import com.ibm.mapper.model.algorithms.MD4;
import com.ibm.mapper.model.algorithms.SHA;
import com.ibm.mapper.model.algorithms.SHA2;
import com.ibm.mapper.model.algorithms.Scrypt;
import com.ibm.mapper.model.functionality.Digest;
import com.ibm.mapper.model.functionality.Generate;
import com.ibm.mapper.model.functionality.KeyDerivation;
import com.ibm.mapper.model.padding.PKCS7;
import com.ibm.mapper.utils.DetectionLocation;
import java.util.Optional;
import javax.annotation.Nonnull;
import javax.annotation.Nullable;
import org.sonar.plugins.java.api.tree.Tree;

/**
 * Translates the findings of the Spring Security Crypto rules ({@code
 * com.ibm.plugin.rules.detection.spring}). A finding names the constructor or factory method; the
 * algorithm follows from it, from the arguments the call passes ({@link SpringArguments}) and from
 * the defaults Spring Security 7.2 applies to those it omits. Those defaults were read from the
 * library's bytecode and are kept as constants here, next to the overload they belong to.
 *
 * <p>Algorithm names in JCA form ({@code PBKDF2WithHmacSHA256}, {@code AES/GCM/NoPadding}, {@code
 * RSA/ECB/OAEPPadding}) go through the JCA mappers, so a Spring finding reads like the JCA call it
 * makes.
 */
@SuppressWarnings("java:S1192")
public final class SpringTranslator {

    private static final String PACKAGE = "org.springframework.security.crypto.";
    private static final String SECRET_KEY = "javax.crypto.SecretKey";

    /** Encryptors.standard/stronger and AesBytesEncryptor derive their AES key like this. */
    private static final String LEGACY_KDF = "HmacSHA1";

    private static final int LEGACY_KDF_ITERATIONS = 1024;

    /** AesGcmBytesEncryptor/AesCbcBytesEncryptor.withPassword derive their AES key like this. */
    private static final String BUILDER_KDF = "HmacSHA256";

    private static final int BUILDER_KDF_ITERATIONS = 600_000;

    private static final int AES_KEY_LENGTH = 256;

    /** BCryptPasswordEncoder and BCrypt.gensalt without a strength. */
    private static final int DEFAULT_BCRYPT_COST = 10;

    @Nonnull
    public Optional<INode> translate(
            @Nonnull IValue<Tree> value, @Nonnull DetectionLocation location) {
        if (!(value instanceof ValueAction<Tree>)) {
            return Optional.empty();
        }
        final SpringArguments args = SpringArguments.of(value.getLocation());
        return Optional.ofNullable(
                switch (value.asString()) {
                    // password encoders
                    case "BCryptPasswordEncoder" -> bcryptPasswordEncoder(args, location);
                    case "BCrypt.gensalt" -> {
                        final int cost = args.indexOfType("int");
                        yield cost < 0
                                ? bcrypt(DEFAULT_BCRYPT_COST, location)
                                : bcrypt(args.integer(cost).orElse(null), location);
                    }
                    case "BCrypt.hashpw", "BCrypt.checkpw" -> bcrypt(null, location);
                    // (saltLength, hashLength, parallelism, memory, iterations)
                    case "Argon2PasswordEncoder" ->
                            argon2(
                                    args.integer(0).orElse(null),
                                    args.integer(1).orElse(null),
                                    args.integer(2).orElse(null),
                                    args.integer(3).orElse(null),
                                    args.integer(4).orElse(null),
                                    location);
                    case "Argon2PasswordEncoder.defaultsForSpringSecurity_v5_2" ->
                            argon2(16, 32, 1, 4096, 3, location);
                    case "Argon2PasswordEncoder.defaultsForSpringSecurity_v5_8" ->
                            argon2(16, 32, 1, 16384, 2, location);
                    // (cpuCost, memoryCost, parallelization, keyLength, saltLength)
                    case "SCryptPasswordEncoder" ->
                            scrypt(
                                    args.integer(3).orElse(null),
                                    args.integer(4).orElse(null),
                                    location);
                    case "SCryptPasswordEncoder.defaultsForSpringSecurity_v4_1" ->
                            scrypt(32, 64, location);
                    case "SCryptPasswordEncoder.defaultsForSpringSecurity_v5_8" ->
                            scrypt(32, 16, location);
                    case "Pbkdf2PasswordEncoder" -> pbkdf2PasswordEncoder(args, location);
                    case "Pbkdf2PasswordEncoder.defaultsForSpringSecurity_v5_5" ->
                            pbkdf2("HmacSHA256", 185_000, 8, location);
                    case "Pbkdf2PasswordEncoder.defaultsForSpringSecurity_v5_8" ->
                            pbkdf2("HmacSHA256", 310_000, 16, location);
                    // SHA-256 over salt, secret and password, iterated 1024 times
                    case "StandardPasswordEncoder" -> {
                        final INode sha256 = digest(new SHA2(256, location), location);
                        sha256.put(new NumberOfIterations(1024, location));
                        yield sha256;
                    }
                    case "MessageDigestPasswordEncoder" ->
                            args.string(0)
                                    .flatMap(name ->
                                            new JcaMessageDigestMapper().parse(name, location))
                                    .map(md -> digest(md, location))
                                    .orElse(null);
                    case "LdapShaPasswordEncoder" -> digest(new SHA(location), location);
                    case "Md4PasswordEncoder" -> digest(new MD4(location), location);
                    // (idForEncode, idToPasswordEncoder, ...): reported as the encoder it encodes
                    // with, by the ids PasswordEncoderFactories registers
                    case "DelegatingPasswordEncoder" ->
                            args.string(0).map(id -> encoderById(id, location)).orElse(null);
                    case "PasswordEncoderFactories.createDelegatingPasswordEncoder" ->
                            encoderById("bcrypt", location);

                    // encryptors
                    case "Encryptors.stronger", "Encryptors.delux" ->
                            aes("AES/GCM/NoPadding", AES_KEY_LENGTH, legacyKdf(location), location);
                    case "Encryptors.standard", "Encryptors.text" ->
                            aes(
                                    "AES/CBC/PKCS5Padding",
                                    AES_KEY_LENGTH,
                                    legacyKdf(location),
                                    location);
                    case "AesBytesEncryptor" -> aesBytesEncryptor(args, location);
                    case "AesGcmBytesEncryptor.withPassword" ->
                            aes(
                                    "AES/GCM/NoPadding",
                                    AES_KEY_LENGTH,
                                    builderKdf(location),
                                    location);
                    case "AesCbcBytesEncryptor.withPassword" ->
                            aes(
                                    "AES/CBC/PKCS5Padding",
                                    AES_KEY_LENGTH,
                                    builderKdf(location),
                                    location);
                    case "AesGcmBytesEncryptor.withSecretKey" ->
                            aes("AES/GCM/NoPadding", null, null, location);
                    case "AesCbcBytesEncryptor.withSecretKey" ->
                            aes("AES/CBC/PKCS5Padding", null, null, location);
                    // Bouncy Castle's PKCS5S2 generator is PBKDF2 with HMAC-SHA1
                    case "BouncyCastleAesGcmBytesEncryptor" ->
                            aes("AES/GCM/NoPadding", AES_KEY_LENGTH, legacyKdf(location), location);
                    case "BouncyCastleAesCbcBytesEncryptor" -> {
                        // JCA spells Bouncy Castle's PKCS7 padding PKCS5Padding; the mapper only
                        // knows that spelling, so the padding is set afterwards
                        final INode aes =
                                aes(
                                        "AES/CBC/PKCS5Padding",
                                        AES_KEY_LENGTH,
                                        legacyKdf(location),
                                        location);
                        if (aes != null) {
                            aes.put(new PKCS7(location));
                        }
                        yield aes;
                    }
                    case "RsaRawEncryptor" -> rsa(args, location);
                    case "RsaSecretEncryptor" -> rsaSecretEncryptor(args, location);

                    // key generators: SecureRandom
                    case "KeyGenerators.secureRandom",
                            "KeyGenerators.shared",
                            "KeyGenerators.string",
                            "Base64StringKeyGenerator" ->
                            new JcaPRNGMapper()
                                    .parse("NativePRNG", location)
                                    .map(prng -> {
                                        prng.put(new Generate(location));
                                        return (INode) prng;
                                    })
                                    .orElse(null);
                    default -> null;
                });
    }

    /*
     * password encoders
     */

    /**
     * {@code ()}, {@code (int)}, {@code (BCryptVersion)}, {@code (BCryptVersion, int)} and the same
     * with a {@code SecureRandom}: the strength is the {@code int}, 10 when there is none or it is
     * -1.
     */
    @Nonnull
    private static INode bcryptPasswordEncoder(
            @Nonnull SpringArguments args, @Nonnull DetectionLocation location) {
        final int strength = args.indexOfType("int");
        if (strength < 0) {
            return bcrypt(DEFAULT_BCRYPT_COST, location);
        }
        return bcrypt(
                args.integer(strength).map(s -> s == -1 ? DEFAULT_BCRYPT_COST : s).orElse(null),
                location);
    }

    @Nonnull
    private static INode bcrypt(@Nullable Integer cost, @Nonnull DetectionLocation location) {
        final Bcrypt bcrypt = cost == null ? new Bcrypt(location) : new Bcrypt(cost, location);
        bcrypt.put(new KeyDerivation(location));
        return bcrypt;
    }

    /** Spring's Argon2PasswordEncoder always uses Argon2id. Lengths are in bytes. */
    @Nonnull
    private static INode argon2(
            @Nullable Integer saltLength,
            @Nullable Integer hashLength,
            @Nullable Integer parallelism,
            @Nullable Integer memoryKiB,
            @Nullable Integer iterations,
            @Nonnull DetectionLocation location) {
        final Argon2 argon2 =
                memoryKiB != null && iterations != null && parallelism != null
                        ? new Argon2(
                                Argon2.Variant.ID, memoryKiB, iterations, parallelism, location)
                        : new Argon2(Argon2.Variant.ID, location);
        if (saltLength != null) {
            argon2.put(new SaltLength(saltLength * 8, location));
        }
        if (hashLength != null) {
            argon2.put(new TagLength(hashLength * 8, location));
        }
        argon2.put(new KeyDerivation(location));
        return argon2;
    }

    /** Lengths are in bytes. */
    @Nonnull
    private static INode scrypt(
            @Nullable Integer keyLength,
            @Nullable Integer saltLength,
            @Nonnull DetectionLocation location) {
        final Scrypt scrypt = new Scrypt(location);
        if (keyLength != null) {
            scrypt.put(new KeyLength(keyLength * 8, location));
        }
        if (saltLength != null) {
            scrypt.put(new SaltLength(saltLength * 8, location));
        }
        scrypt.put(new KeyDerivation(location));
        return scrypt;
    }

    /**
     * {@code (secret, saltLength, iterations, SecretKeyFactoryAlgorithm)} and {@code (secret,
     * saltLength, iterations, hashWidth)}, which uses the default PBKDF2WithHmacSHA256.
     */
    @Nullable private static INode pbkdf2PasswordEncoder(
            @Nonnull SpringArguments args, @Nonnull DetectionLocation location) {
        final String prf;
        if (args.isType(3, "int")) {
            prf = "HmacSHA256";
        } else {
            final Optional<String> algorithm =
                    args.enumConstant(
                            3,
                            PACKAGE + "password.Pbkdf2PasswordEncoder$SecretKeyFactoryAlgorithm");
            if (algorithm.isEmpty() || !algorithm.get().startsWith("PBKDF2With")) {
                return null;
            }
            prf = algorithm.get().substring("PBKDF2With".length());
        }
        return pbkdf2(prf, args.integer(2).orElse(null), args.integer(1).orElse(null), location);
    }

    /** {@code prf} in JCA form ({@code HmacSHA256}); the salt length in bytes. */
    @Nullable private static INode pbkdf2(
            @Nonnull String prf,
            @Nullable Integer iterations,
            @Nullable Integer saltLength,
            @Nonnull DetectionLocation location) {
        return new JcaPBKDFMapper()
                .parse("PBKDF2With" + prf, location)
                .map(pbkdf2 -> {
                    if (iterations != null) {
                        pbkdf2.put(new NumberOfIterations(iterations, location));
                    }
                    if (saltLength != null) {
                        pbkdf2.put(new SaltLength(saltLength * 8, location));
                    }
                    pbkdf2.put(new KeyDerivation(location));
                    return (INode) pbkdf2;
                })
                .orElse(null);
    }

    @Nonnull
    private static INode digest(@Nonnull INode messageDigest, @Nonnull DetectionLocation location) {
        messageDigest.put(new Digest(location));
        return messageDigest;
    }

    /** The encoders {@code PasswordEncoderFactories.createDelegatingPasswordEncoder()} maps. */
    @Nullable private static INode encoderById(@Nonnull String id, @Nonnull DetectionLocation location) {
        return switch (id) {
            case "bcrypt" -> bcrypt(DEFAULT_BCRYPT_COST, location);
            case "ldap", "SHA-1" -> digest(new SHA(location), location);
            case "MD4" -> digest(new MD4(location), location);
            case "MD5", "SHA-256" ->
                    new JcaMessageDigestMapper()
                            .parse(id, location)
                            .map(md -> digest(md, location))
                            .orElse(null);
            case "sha256" -> {
                final INode sha256 = digest(new SHA2(256, location), location);
                sha256.put(new NumberOfIterations(1024, location));
                yield sha256;
            }
            case "pbkdf2" -> pbkdf2("HmacSHA256", 185_000, 8, location);
            case "pbkdf2@SpringSecurity_v5_8" -> pbkdf2("HmacSHA256", 310_000, 16, location);
            case "scrypt" -> scrypt(32, 64, location);
            case "scrypt@SpringSecurity_v5_8" -> scrypt(32, 16, location);
            case "argon2" -> argon2(16, 32, 1, 4096, 3, location);
            case "argon2@SpringSecurity_v5_8" -> argon2(16, 32, 1, 16384, 2, location);
            // "noop" stores passwords in plain text: no cryptography to report
            default -> null;
        };
    }

    /*
     * encryptors
     */

    /**
     * {@code (password, salt[, ivGenerator[, CipherAlgorithm]])}: a key derived with
     * PBKDF2WithHmacSHA1, CBC unless GCM is passed; {@code (SecretKey, ivGenerator,
     * CipherAlgorithm)}: the caller's key.
     */
    @Nullable private static INode aesBytesEncryptor(
            @Nonnull SpringArguments args, @Nonnull DetectionLocation location) {
        final boolean ownKey = args.isType(0, SECRET_KEY);
        final int algorithmIndex = ownKey ? 2 : 3;
        final String mode =
                args.size() > algorithmIndex
                        ? args.enumConstant(
                                        algorithmIndex,
                                        PACKAGE + "encrypt.AesBytesEncryptor$CipherAlgorithm")
                                .orElse(null)
                        : "CBC";
        final String transformation =
                "GCM".equals(mode)
                        ? "AES/GCM/NoPadding"
                        : "CBC".equals(mode) ? "AES/CBC/PKCS5Padding" : "AES";
        return ownKey
                ? aes(transformation, null, null, location)
                : aes(transformation, AES_KEY_LENGTH, legacyKdf(location), location);
    }

    @Nullable private static INode aes(
            @Nonnull String transformation,
            @Nullable Integer keyLength,
            @Nullable INode keyDerivation,
            @Nonnull DetectionLocation location) {
        return new JcaCipherMapper()
                .parse(transformation, location)
                .map(aes -> {
                    if (keyLength != null) {
                        aes.put(new KeyLength(keyLength, location));
                    }
                    if (keyDerivation != null) {
                        aes.put(keyDerivation);
                    }
                    return (INode) aes;
                })
                .orElse(null);
    }

    @Nullable private static INode legacyKdf(@Nonnull DetectionLocation location) {
        return pbkdf2(LEGACY_KDF, LEGACY_KDF_ITERATIONS, null, location);
    }

    @Nullable private static INode builderKdf(@Nonnull DetectionLocation location) {
        return pbkdf2(BUILDER_KDF, BUILDER_KDF_ITERATIONS, null, location);
    }

    /** {@code RsaAlgorithm.DEFAULT} is JCA's "RSA" (PKCS#1 v1.5), {@code OAEP} is OAEP. */
    @Nullable private static INode rsa(@Nonnull SpringArguments args, @Nonnull DetectionLocation location) {
        final String rsaAlgorithm = PACKAGE + "encrypt.RsaAlgorithm";
        final int index = args.indexOfType(rsaAlgorithm);
        final String transformation;
        if (index < 0) {
            transformation = "RSA";
        } else {
            final Optional<String> constant = args.enumConstant(index, rsaAlgorithm);
            transformation =
                    constant.map(c -> c.equals("OAEP") ? "RSA/ECB/OAEPPadding" : "RSA")
                            .orElse("RSA");
            if (constant.isEmpty()) {
                // an RsaAlgorithm that is not a constant: the padding is unknown
                return new JcaCipherMapper()
                        .parse("RSA", location)
                        .map(INode.class::cast)
                        .orElse(null);
            }
        }
        return new JcaCipherMapper()
                .parse(transformation, location)
                .map(INode.class::cast)
                .orElse(null);
    }

    /**
     * RSA that encrypts a random password, with which {@code Encryptors.standard} (CBC, the
     * default) or, if the {@code gcm} flag is true, {@code Encryptors.stronger} encrypts the data.
     */
    @Nullable private static INode rsaSecretEncryptor(
            @Nonnull SpringArguments args, @Nonnull DetectionLocation location) {
        final INode rsa = rsa(args, location);
        if (rsa == null) {
            return null;
        }
        final int gcmIndex = args.indexOfType("boolean");
        final Optional<Boolean> gcm = gcmIndex < 0 ? Optional.of(false) : args.bool(gcmIndex);
        final INode aes =
                gcm.map(isGcm ->
                                isGcm
                                        ? aes(
                                                "AES/GCM/NoPadding",
                                                AES_KEY_LENGTH,
                                                legacyKdf(location),
                                                location)
                                        : aes(
                                                "AES/CBC/PKCS5Padding",
                                                AES_KEY_LENGTH,
                                                legacyKdf(location),
                                                location))
                        .orElseGet(() -> aes("AES", AES_KEY_LENGTH, legacyKdf(location), location));
        if (aes != null) {
            rsa.put(aes);
        }
        return rsa;
    }
}
