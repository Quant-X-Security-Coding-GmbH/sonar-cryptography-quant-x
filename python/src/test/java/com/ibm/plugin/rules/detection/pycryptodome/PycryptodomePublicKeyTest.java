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
import com.ibm.engine.model.KeyAction;
import com.ibm.engine.model.ValueAction;
import com.ibm.engine.model.context.PrivateKeyContext;
import com.ibm.engine.model.context.PublicKeyContext;
import com.ibm.mapper.model.EllipticCurve;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.KeyLength;
import com.ibm.mapper.model.PrivateKey;
import com.ibm.mapper.model.PublicKeyEncryption;
import com.ibm.mapper.model.Signature;
import com.ibm.mapper.model.functionality.KeyGeneration;
import java.util.List;
import javax.annotation.Nonnull;
import org.junit.jupiter.api.Test;
import org.sonar.plugins.python.api.PythonCheck;
import org.sonar.plugins.python.api.PythonVisitorContext;
import org.sonar.plugins.python.api.symbols.Symbol;
import org.sonar.plugins.python.api.tree.Tree;
import org.sonar.python.checks.utils.PythonCheckVerifier;

class PycryptodomePublicKeyTest extends PycryptodomeTestBase {

    PycryptodomePublicKeyTest() {
        super(PrivateKeyContext.class, PublicKeyContext.class);
    }

    @Test
    void test() {
        PythonCheckVerifier.verify(FIXTURES + "PycryptodomePublicKeyTestFile.py", this);
    }

    @Override
    void asserts(
            int line,
            @Nonnull IValue<Tree> value,
            @Nonnull List<DetectionStore<PythonCheck, Tree, Symbol, PythonVisitorContext>> children,
            @Nonnull INode root) {
        if (line <= 13) {
            // generate(): a generated private key
            assertThat(value).isInstanceOf(KeyAction.class);
            assertThat(root.getKind()).isEqualTo(PrivateKey.class);
            assertThat(root.getChildren()).containsKey(KeyGeneration.class);
        } else {
            // import_key()/importKey()/construct(): only the algorithm
            assertThat(value).isInstanceOf(ValueAction.class);
            assertThat(root.getKind()).isNotEqualTo(PrivateKey.class);
        }
        switch (line) {
            case 6, 8 -> {
                assertThat(capturedParameter(children)).isEqualTo("2048");
                assertThat(child(root, KeyLength.class).asString()).isEqualTo("2048");
            }
            case 7 -> {
                // keyword bits=
                assertThat(capturedParameter(children)).isEqualTo("3072");
                assertThat(child(root, KeyLength.class).asString()).isEqualTo("3072");
            }
            case 9 -> assertThat(child(root, KeyLength.class).asString()).isEqualTo("1024");
            case 10 -> {
                // the curve comes from the call itself, not from a captured parameter
                assertThat(children).isEmpty();
                final INode ec = child(root, PublicKeyEncryption.class);
                assertThat(child(ec, EllipticCurve.class).asString()).isEqualTo("secp256r1");
            }
            case 12 -> assertThat(child(root, Signature.class).asString()).isEqualTo("Ed25519");
            case 19 ->
                    assertThat(child(root, EllipticCurve.class).asString()).isEqualTo("secp521r1");
            default -> {
                // covered by the fixture's Noncompliant message
            }
        }
    }
}
