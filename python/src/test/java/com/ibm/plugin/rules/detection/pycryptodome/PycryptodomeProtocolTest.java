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
package com.ibm.plugin.rules.detection.pycryptodome;

import static org.assertj.core.api.Assertions.assertThat;

import com.ibm.engine.detection.DetectionStore;
import com.ibm.engine.model.IValue;
import com.ibm.engine.model.context.KeyAgreementContext;
import com.ibm.engine.model.context.KeyDerivationFunctionContext;
import com.ibm.engine.model.context.ProtocolContext;
import com.ibm.mapper.model.AuthenticatedEncryption;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.MessageDigest;
import com.ibm.mapper.model.ParameterSetIdentifier;
import com.ibm.mapper.model.algorithms.Bcrypt;
import com.ibm.mapper.model.functionality.KeyDerivation;
import java.util.List;
import javax.annotation.Nonnull;
import org.junit.jupiter.api.Test;
import org.sonar.plugins.python.api.PythonCheck;
import org.sonar.plugins.python.api.PythonVisitorContext;
import org.sonar.plugins.python.api.symbols.Symbol;
import org.sonar.plugins.python.api.tree.Tree;
import org.sonar.python.checks.utils.PythonCheckVerifier;

class PycryptodomeProtocolTest extends PycryptodomeTestBase {

    PycryptodomeProtocolTest() {
        super(KeyDerivationFunctionContext.class, KeyAgreementContext.class, ProtocolContext.class);
    }

    @Test
    void test() {
        PythonCheckVerifier.verify(FIXTURES + "PycryptodomeProtocolTestFile.py", this);
    }

    @Override
    void asserts(
            int line,
            @Nonnull IValue<Tree> value,
            @Nonnull List<DetectionStore<PythonCheck, Tree, Symbol, PythonVisitorContext>> children,
            @Nonnull INode root) {
        if (line <= 18) {
            assertThat(root.getChildren()).containsKey(KeyDerivation.class);
        }
        switch (line) {
            case 9, 11 -> {
                // hashAlgo / hmac_hash_module absent: SHA-1 default
                assertThat(children).isEmpty();
                assertThat(child(root, MessageDigest.class).asString()).isEqualTo("SHA-1");
            }
            case 10 -> {
                // positional hashAlgo
                assertThat(capturedParameter(children)).isEqualTo("MD5");
                assertThat(child(root, MessageDigest.class).asString()).isEqualTo("MD5");
            }
            case 12 -> {
                assertThat(capturedParameter(children)).isEqualTo("SHA512");
                assertThat(child(root, MessageDigest.class).asString()).isEqualTo("SHA-512");
            }
            case 13 ->
                    // a custom prf: no digest is assumed
                    assertThat(root.getChildren()).doesNotContainKey(MessageDigest.class);
            case 14 -> {
                assertThat(capturedParameter(children)).isEqualTo("SHA256");
                assertThat(child(root, MessageDigest.class).asString()).isEqualTo("SHA-256");
            }
            case 16, 23, 25 -> {
                // cost: positional, keyword, and through a variable
                final String cost = line == 16 ? "12" : line == 23 ? "14" : "10";
                assertThat(root).isInstanceOf(Bcrypt.class);
                assertThat(child(root, ParameterSetIdentifier.class).asString()).isEqualTo(cost);
            }
            case 17 -> {
                // bcrypt_check takes no cost
                assertThat(root).isInstanceOf(Bcrypt.class);
                assertThat(root.getChildren()).doesNotContainKey(ParameterSetIdentifier.class);
            }
            case 20 -> {
                assertThat(capturedParameter(children)).isEqualTo("AES256_GCM");
                assertThat(child(root, AuthenticatedEncryption.class).asString())
                        .isEqualTo("AES-256-GCM");
            }
            default -> {
                // covered by the fixture's Noncompliant message
            }
        }
    }
}
