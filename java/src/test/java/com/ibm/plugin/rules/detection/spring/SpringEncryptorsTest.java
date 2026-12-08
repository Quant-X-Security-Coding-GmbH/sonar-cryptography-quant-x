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

class SpringEncryptorsTest extends TestBase {

    private final List<String> found = new ArrayList<>();

    protected SpringEncryptorsTest() {
        super(RuleSets.rulesOf(SpringEncryptors.class));
    }

    @Test
    void test() {
        CheckVerifier.newVerifier()
                .onFile("src/test/files/rules/detection/spring/SpringEncryptorsTestFile.java")
                .withChecks(this)
                .withClassPath(SpringSecurityJars.latestJars)
                .verifyIssues();
        assertThat(found)
                .containsExactly(
                        // Encryptors.stronger(password, salt)
                        "AuthenticatedEncryption=AES-256-GCM[BlockSize=128, KeyLength=256, Mode=GCM, Oid=2.16.840.1.101.3.4.1.46, PasswordBasedKeyDerivationFunction=PBKDF2-HMAC-SHA-1[KeyDerivation=KEYDERIVATION, Mac=HMAC-SHA-1[MessageDigest=SHA-1[BlockSize=512, Digest=DIGEST, DigestSize=160, Oid=1.3.14.3.2.26], Oid=1.2.840.113549.2.7, Tag=TAG], NumberOfIterations=1024]]",
                        // Encryptors.standard(password, salt)
                        "BlockCipher=AES-256-CBC-PKCS5[BlockSize=128, KeyLength=256, Mode=CBC, Oid=2.16.840.1.101.3.4.1.42, Padding=PKCS5, PasswordBasedKeyDerivationFunction=PBKDF2-HMAC-SHA-1[KeyDerivation=KEYDERIVATION, Mac=HMAC-SHA-1[MessageDigest=SHA-1[BlockSize=512, Digest=DIGEST, DigestSize=160, Oid=1.3.14.3.2.26], Oid=1.2.840.113549.2.7, Tag=TAG], NumberOfIterations=1024]]",
                        // Encryptors.text(password, salt)
                        "BlockCipher=AES-256-CBC-PKCS5[BlockSize=128, KeyLength=256, Mode=CBC, Oid=2.16.840.1.101.3.4.1.42, Padding=PKCS5, PasswordBasedKeyDerivationFunction=PBKDF2-HMAC-SHA-1[KeyDerivation=KEYDERIVATION, Mac=HMAC-SHA-1[MessageDigest=SHA-1[BlockSize=512, Digest=DIGEST, DigestSize=160, Oid=1.3.14.3.2.26], Oid=1.2.840.113549.2.7, Tag=TAG], NumberOfIterations=1024]]",
                        // new AesBytesEncryptor(password, salt)
                        "BlockCipher=AES-256-CBC-PKCS5[BlockSize=128, KeyLength=256, Mode=CBC, Oid=2.16.840.1.101.3.4.1.42, Padding=PKCS5, PasswordBasedKeyDerivationFunction=PBKDF2-HMAC-SHA-1[KeyDerivation=KEYDERIVATION, Mac=HMAC-SHA-1[MessageDigest=SHA-1[BlockSize=512, Digest=DIGEST, DigestSize=160, Oid=1.3.14.3.2.26], Oid=1.2.840.113549.2.7, Tag=TAG], NumberOfIterations=1024]]",
                        // new AesBytesEncryptor(password, salt, KeyGenerators.secureRandom(16),
                        // AesBytesEncryptor.CipherAlgorithm.GCM)
                        "AuthenticatedEncryption=AES-256-GCM[BlockSize=128, KeyLength=256, Mode=GCM, Oid=2.16.840.1.101.3.4.1.46, PasswordBasedKeyDerivationFunction=PBKDF2-HMAC-SHA-1[KeyDerivation=KEYDERIVATION, Mac=HMAC-SHA-1[MessageDigest=SHA-1[BlockSize=512, Digest=DIGEST, DigestSize=160, Oid=1.3.14.3.2.26], Oid=1.2.840.113549.2.7, Tag=TAG], NumberOfIterations=1024]]",
                        // new AesBytesEncryptor(key, KeyGenerators.secureRandom(12),
                        // AesBytesEncryptor.CipherAlgorithm.GCM)
                        "AuthenticatedEncryption=AES-GCM[BlockSize=128, Mode=GCM, Oid=2.16.840.1.101.3.4.1]",
                        // AesGcmBytesEncryptor.withPassword(password, salt)
                        "AuthenticatedEncryption=AES-256-GCM[BlockSize=128, KeyLength=256, Mode=GCM, Oid=2.16.840.1.101.3.4.1.46, PasswordBasedKeyDerivationFunction=PBKDF2-HMAC-SHA-256[KeyDerivation=KEYDERIVATION, Mac=HMAC-SHA-256[MessageDigest=SHA-256[BlockSize=512, Digest=DIGEST, DigestSize=256, Oid=2.16.840.1.101.3.4.2.1], Oid=1.2.840.113549.2.9, Tag=TAG], NumberOfIterations=600000]]",
                        // AesCbcBytesEncryptor.withSecretKey(key)
                        "BlockCipher=AES-CBC-PKCS5[BlockSize=128, Mode=CBC, Oid=2.16.840.1.101.3.4.1, Padding=PKCS5]",
                        // new BouncyCastleAesGcmBytesEncryptor(password, salt)
                        "AuthenticatedEncryption=AES-256-GCM[BlockSize=128, KeyLength=256, Mode=GCM, Oid=2.16.840.1.101.3.4.1.46, PasswordBasedKeyDerivationFunction=PBKDF2-HMAC-SHA-1[KeyDerivation=KEYDERIVATION, Mac=HMAC-SHA-1[MessageDigest=SHA-1[BlockSize=512, Digest=DIGEST, DigestSize=160, Oid=1.3.14.3.2.26], Oid=1.2.840.113549.2.7, Tag=TAG], NumberOfIterations=1024]]",
                        // new BouncyCastleAesCbcBytesEncryptor(password, salt)
                        "BlockCipher=AES-256-CBC-PKCS7[BlockSize=128, KeyLength=256, Mode=CBC, Oid=2.16.840.1.101.3.4.1.42, Padding=PKCS7, PasswordBasedKeyDerivationFunction=PBKDF2-HMAC-SHA-1[KeyDerivation=KEYDERIVATION, Mac=HMAC-SHA-1[MessageDigest=SHA-1[BlockSize=512, Digest=DIGEST, DigestSize=160, Oid=1.3.14.3.2.26], Oid=1.2.840.113549.2.7, Tag=TAG], NumberOfIterations=1024]]",
                        // new RsaRawEncryptor(keyPair)
                        "PublicKeyEncryption=RSA[Oid=1.2.840.113549.1.1.1]",
                        // new RsaRawEncryptor(RsaAlgorithm.OAEP)
                        "PublicKeyEncryption=RSA-OAEP[Mode=ECB, Oid=1.2.840.113549.1.1.7, Padding=OAEP]",
                        // new RsaSecretEncryptor(keyPair, RsaAlgorithm.OAEP, "salt", true)
                        "PublicKeyEncryption=RSA-OAEP[AuthenticatedEncryption=AES-256-GCM[BlockSize=128, KeyLength=256, Mode=GCM, Oid=2.16.840.1.101.3.4.1.46, PasswordBasedKeyDerivationFunction=PBKDF2-HMAC-SHA-1[KeyDerivation=KEYDERIVATION, Mac=HMAC-SHA-1[MessageDigest=SHA-1[BlockSize=512, Digest=DIGEST, DigestSize=160, Oid=1.3.14.3.2.26], Oid=1.2.840.113549.2.7, Tag=TAG], NumberOfIterations=1024]], Mode=ECB, Oid=1.2.840.113549.1.1.7, Padding=OAEP]",
                        // new RsaSecretEncryptor(keyPair, algorithm)
                        "PublicKeyEncryption=RSA[BlockCipher=AES-256-CBC-PKCS5[BlockSize=128, KeyLength=256, Mode=CBC, Oid=2.16.840.1.101.3.4.1.42, Padding=PKCS5, PasswordBasedKeyDerivationFunction=PBKDF2-HMAC-SHA-1[KeyDerivation=KEYDERIVATION, Mac=HMAC-SHA-1[MessageDigest=SHA-1[BlockSize=512, Digest=DIGEST, DigestSize=160, Oid=1.3.14.3.2.26], Oid=1.2.840.113549.2.7, Tag=TAG], NumberOfIterations=1024]], Oid=1.2.840.113549.1.1.1]");
    }

    /** Renders a node and its children as {@code Kind=value[children]}, children sorted. */
    static String render(@Nonnull INode node) {
        String self = node.getKind().getSimpleName() + "=" + node.asString();
        List<String> children =
                node.getChildren().values().stream()
                        .map(SpringEncryptorsTest::render)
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
