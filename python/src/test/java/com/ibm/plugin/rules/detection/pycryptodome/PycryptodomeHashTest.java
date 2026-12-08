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
import com.ibm.engine.model.ValueAction;
import com.ibm.engine.model.context.DigestContext;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.MessageDigest;
import com.ibm.mapper.model.functionality.Digest;
import java.util.List;
import javax.annotation.Nonnull;
import org.junit.jupiter.api.Test;
import org.sonar.plugins.python.api.PythonCheck;
import org.sonar.plugins.python.api.PythonVisitorContext;
import org.sonar.plugins.python.api.symbols.Symbol;
import org.sonar.plugins.python.api.tree.Tree;
import org.sonar.python.checks.utils.PythonCheckVerifier;

class PycryptodomeHashTest extends PycryptodomeTestBase {

    PycryptodomeHashTest() {
        super(DigestContext.class);
    }

    @Test
    void test() {
        PythonCheckVerifier.verify(FIXTURES + "PycryptodomeHashTestFile.py", this);
    }

    @Override
    void asserts(
            int line,
            @Nonnull IValue<Tree> value,
            @Nonnull List<DetectionStore<PythonCheck, Tree, Symbol, PythonVisitorContext>> children,
            @Nonnull INode root) {
        assertThat(value).isInstanceOf(ValueAction.class);
        assertThat(children).isEmpty();
        assertThat(root.getChildren()).containsKey(Digest.class);
        if (line == 18 || line == 19) {
            // SHA512.new(truncate=...) is SHA-512/t, built on SHA-512
            assertThat(value.asString()).isEqualTo("SHA512");
            assertThat(child(root, MessageDigest.class).asString()).isEqualTo("SHA-512");
        }
        if (line == 17) {
            assertThat(root.asString()).isEqualTo("SHA-512");
        }
    }
}
