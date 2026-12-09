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
import com.ibm.engine.model.context.MacContext;
import com.ibm.mapper.model.BlockCipher;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.MessageDigest;
import com.ibm.mapper.model.StreamCipher;
import java.util.List;
import javax.annotation.Nonnull;
import org.junit.jupiter.api.Test;
import org.sonar.plugins.python.api.PythonCheck;
import org.sonar.plugins.python.api.PythonVisitorContext;
import org.sonar.plugins.python.api.symbols.Symbol;
import org.sonar.plugins.python.api.tree.Tree;
import org.sonar.python.checks.utils.PythonCheckVerifier;

class PycryptodomeMacTest extends PycryptodomeTestBase {

    PycryptodomeMacTest() {
        super(MacContext.class);
    }

    @Test
    void test() {
        PythonCheckVerifier.verify(FIXTURES + "PycryptodomeMacTestFile.py", this);
    }

    @Override
    void asserts(
            int line,
            @Nonnull IValue<Tree> value,
            @Nonnull List<DetectionStore<PythonCheck, Tree, Symbol, PythonVisitorContext>> children,
            @Nonnull INode root) {
        switch (line) {
            case 6 -> {
                // digestmod absent: MD5 default
                assertThat(children).isEmpty();
                assertThat(child(root, MessageDigest.class).asString()).isEqualTo("MD5");
            }
            case 7 -> {
                // keyword digestmod replaces the default instead of adding a second digest
                assertThat(capturedParameter(children)).isEqualTo("SHA256");
                assertThat(child(root, MessageDigest.class).asString()).isEqualTo("SHA-256");
            }
            case 8 -> {
                // positional digestmod
                assertThat(capturedParameter(children)).isEqualTo("SHA3_512");
                assertThat(child(root, MessageDigest.class).asString()).isEqualTo("SHA3-512");
            }
            case 9, 10 -> {
                assertThat(capturedParameter(children)).isEqualTo("AES");
                assertThat(child(root, BlockCipher.class).asString()).isEqualTo("AES");
            }
            case 11 -> {
                assertThat(capturedParameter(children)).isEqualTo("ChaCha20");
                assertThat(child(root, StreamCipher.class).asString()).isEqualTo("ChaCha20");
            }
            case 27 -> {
                // the lookup resolves to every module in the table; AES is no digest
                assertThat(root.asString()).isEqualTo("HMAC-SHA-256");
                assertThat(root.getChildren()).doesNotContainKey(BlockCipher.class);
            }
            default -> assertThat(children).isEmpty();
        }
    }
}
