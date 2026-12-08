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
package com.ibm.plugin.rules.detection.spring;

import static org.assertj.core.api.Assertions.assertThat;

import com.ibm.engine.detection.DetectionStore;
import com.ibm.engine.rule.RuleSets;
import com.ibm.mapper.model.INode;
import com.ibm.plugin.TestBase;
import java.util.ArrayList;
import java.util.List;
import javax.annotation.Nonnull;
import org.junit.jupiter.api.Test;
import org.sonar.java.checks.verifier.CheckVerifier;
import org.sonar.plugins.java.api.JavaCheck;
import org.sonar.plugins.java.api.JavaFileScannerContext;
import org.sonar.plugins.java.api.semantic.Symbol;
import org.sonar.plugins.java.api.tree.Tree;

class SpringPasswordEncodersTest extends TestBase {

    private final List<String> found = new ArrayList<>();

    protected SpringPasswordEncodersTest() {
        super(RuleSets.rulesOf(SpringPasswordEncoders.class));
    }

    @Test
    void test() {
        CheckVerifier.newVerifier()
                .onFile("src/test/files/rules/detection/spring/SpringPasswordEncodersTestFile.java")
                .withChecks(this)
                .withClassPath(SpringSecurityJars.latestJars)
                .verifyIssues();
        assertThat(found)
                .containsExactly(
                        // new BCryptPasswordEncoder()
                        "PasswordBasedKeyDerivationFunction=bcrypt-10[KeyDerivation=KEYDERIVATION, ParameterSetIdentifier=10]",
                        // new BCryptPasswordEncoder(12)
                        "PasswordBasedKeyDerivationFunction=bcrypt-12[KeyDerivation=KEYDERIVATION, ParameterSetIdentifier=12]",
                        // new BCryptPasswordEncoder(BCryptPasswordEncoder.BCryptVersion.$2B, 14,
                        // new SecureRandom())
                        "PasswordBasedKeyDerivationFunction=bcrypt-14[KeyDerivation=KEYDERIVATION, ParameterSetIdentifier=14]",
                        // new BCryptPasswordEncoder(strength)
                        "PasswordBasedKeyDerivationFunction=bcrypt[KeyDerivation=KEYDERIVATION]",
                        // BCrypt.gensalt()
                        "PasswordBasedKeyDerivationFunction=bcrypt-10[KeyDerivation=KEYDERIVATION, ParameterSetIdentifier=10]",
                        // BCrypt.gensalt(13)
                        "PasswordBasedKeyDerivationFunction=bcrypt-13[KeyDerivation=KEYDERIVATION, ParameterSetIdentifier=13]",
                        // BCrypt.hashpw("pw", "salt")
                        "PasswordBasedKeyDerivationFunction=bcrypt[KeyDerivation=KEYDERIVATION]",
                        // PasswordEncoderFactories.createDelegatingPasswordEncoder()
                        "PasswordBasedKeyDerivationFunction=bcrypt-10[KeyDerivation=KEYDERIVATION, ParameterSetIdentifier=10]",
                        // new DelegatingPasswordEncoder("argon2@SpringSecurity_v5_8", encoders)
                        "PasswordBasedKeyDerivationFunction=Argon2id-16384-2-1-16[KeyDerivation=KEYDERIVATION, NumberOfIterations=2, SaltLength=128, TagLength=256]",
                        // new Argon2PasswordEncoder(16, 32, 1, 65536, 3)
                        "PasswordBasedKeyDerivationFunction=Argon2id-65536-3-1-16[KeyDerivation=KEYDERIVATION, NumberOfIterations=3, SaltLength=128, TagLength=256]",
                        // Argon2PasswordEncoder.defaultsForSpringSecurity_v5_2()
                        "PasswordBasedKeyDerivationFunction=Argon2id-4096-3-1-16[KeyDerivation=KEYDERIVATION, NumberOfIterations=3, SaltLength=128, TagLength=256]",
                        // Argon2PasswordEncoder.defaultsForSpringSecurity_v5_8()
                        "PasswordBasedKeyDerivationFunction=Argon2id-16384-2-1-16[KeyDerivation=KEYDERIVATION, NumberOfIterations=2, SaltLength=128, TagLength=256]",
                        // new SCryptPasswordEncoder(65536, 8, 1, 32, 16)
                        "PasswordBasedKeyDerivationFunction=scrypt[KeyDerivation=KEYDERIVATION, KeyLength=256, SaltLength=128]",
                        // SCryptPasswordEncoder.defaultsForSpringSecurity_v4_1()
                        "PasswordBasedKeyDerivationFunction=scrypt[KeyDerivation=KEYDERIVATION, KeyLength=256, SaltLength=512]",
                        // new Pbkdf2PasswordEncoder("secret", 16, 310000,
                        // Pbkdf2PasswordEncoder.SecretKeyFactoryAlgorithm.PBKDF2WithHmacSHA512)
                        "PasswordBasedKeyDerivationFunction=PBKDF2-HMAC-SHA-512[KeyDerivation=KEYDERIVATION, Mac=HMAC-SHA-512[MessageDigest=SHA-512[BlockSize=1024, Digest=DIGEST, DigestSize=512, Oid=2.16.840.1.101.3.4.2.3], Oid=1.2.840.113549.2.11, Tag=TAG], NumberOfIterations=310000, SaltLength=128]",
                        // new Pbkdf2PasswordEncoder("secret", 16, 310000, 256)
                        "PasswordBasedKeyDerivationFunction=PBKDF2-HMAC-SHA-256[KeyDerivation=KEYDERIVATION, Mac=HMAC-SHA-256[MessageDigest=SHA-256[BlockSize=512, Digest=DIGEST, DigestSize=256, Oid=2.16.840.1.101.3.4.2.1], Oid=1.2.840.113549.2.9, Tag=TAG], NumberOfIterations=310000, SaltLength=128]",
                        // Pbkdf2PasswordEncoder.defaultsForSpringSecurity_v5_8()
                        "PasswordBasedKeyDerivationFunction=PBKDF2-HMAC-SHA-256[KeyDerivation=KEYDERIVATION, Mac=HMAC-SHA-256[MessageDigest=SHA-256[BlockSize=512, Digest=DIGEST, DigestSize=256, Oid=2.16.840.1.101.3.4.2.1], Oid=1.2.840.113549.2.9, Tag=TAG], NumberOfIterations=310000, SaltLength=128]",
                        // new StandardPasswordEncoder("secret")
                        "MessageDigest=SHA-256[BlockSize=512, Digest=DIGEST, DigestSize=256, NumberOfIterations=1024, Oid=2.16.840.1.101.3.4.2.1]",
                        // new MessageDigestPasswordEncoder("MD5")
                        "MessageDigest=MD5[BlockSize=512, Digest=DIGEST, DigestSize=128]",
                        // new LdapShaPasswordEncoder()
                        "MessageDigest=SHA-1[BlockSize=512, Digest=DIGEST, DigestSize=160, Oid=1.3.14.3.2.26]",
                        // new Md4PasswordEncoder()
                        "MessageDigest=MD4[BlockSize=512, Digest=DIGEST, DigestSize=128]");
    }

    /** Renders a node and its children as {@code Kind=value[children]}, children sorted. */
    static String render(@Nonnull INode node) {
        String self = node.getKind().getSimpleName() + "=" + node.asString();
        List<String> children =
                node.getChildren().values().stream()
                        .map(SpringPasswordEncodersTest::render)
                        .sorted()
                        .toList();
        return children.isEmpty() ? self : self + children;
    }

    @Override
    public void asserts(
            int findingId,
            @Nonnull DetectionStore<JavaCheck, Tree, Symbol, JavaFileScannerContext> detectionStore,
            @Nonnull List<INode> nodes) {
        nodes.forEach(node -> found.add(render(node)));
    }
}
