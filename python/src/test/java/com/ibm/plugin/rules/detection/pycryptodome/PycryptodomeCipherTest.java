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
import com.ibm.engine.model.context.CipherContext;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.MessageDigest;
import com.ibm.mapper.model.Mode;
import com.ibm.mapper.model.Padding;
import java.util.List;
import javax.annotation.Nonnull;
import org.junit.jupiter.api.Test;
import org.sonar.plugins.python.api.PythonCheck;
import org.sonar.plugins.python.api.PythonVisitorContext;
import org.sonar.plugins.python.api.symbols.Symbol;
import org.sonar.plugins.python.api.tree.Tree;
import org.sonar.python.checks.utils.PythonCheckVerifier;

class PycryptodomeCipherTest extends PycryptodomeTestBase {

    PycryptodomeCipherTest() {
        super(CipherContext.class);
    }

    @Test
    void test() {
        PythonCheckVerifier.verify(FIXTURES + "PycryptodomeCipherTestFile.py", this);
    }

    @Override
    void asserts(
            int line,
            @Nonnull IValue<Tree> value,
            @Nonnull List<DetectionStore<PythonCheck, Tree, Symbol, PythonVisitorContext>> children,
            @Nonnull INode root) {
        if (line >= 9 && line <= 28) {
            // block ciphers: the mode constant is captured below the cipher
            assertThat(capturedParameter(children)).startsWith("MODE_");
            assertThat(root.getChildren()).containsKey(Mode.class);
        }
        switch (line) {
            case 18, 22, 23 -> {
                // positional, keyword (key=, mode=) and Cryptodome.* forms
                assertThat(value.asString()).isEqualTo("AES");
                assertThat(capturedParameter(children)).isEqualTo("MODE_GCM");
                assertThat(child(root, Mode.class).asString()).isEqualTo("GCM");
            }
            case 14 ->
                    // MODE_OPENPGP is reported as CFB
                    assertThat(child(root, Mode.class).asString()).isEqualTo("CFB");
            case 36 -> {
                // hashAlgo absent: SHA-1 default
                assertThat(children).isEmpty();
                assertThat(child(root, Padding.class).asString()).isEqualTo("OAEP");
                assertThat(child(root, MessageDigest.class).asString()).isEqualTo("SHA-1");
            }
            case 37 -> {
                assertThat(capturedParameter(children)).isEqualTo("SHA256");
                assertThat(child(root, MessageDigest.class).asString()).isEqualTo("SHA-256");
            }
            case 38 -> assertThat(child(root, Padding.class).asString()).isEqualTo("PKCS1");
            default -> {
                // covered by the fixture's Noncompliant message
            }
        }
    }
}
