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
import com.ibm.engine.model.context.DigestContext;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.functionality.Digest;
import java.util.List;
import javax.annotation.Nonnull;
import org.junit.jupiter.api.Test;
import org.sonar.plugins.python.api.PythonCheck;
import org.sonar.plugins.python.api.PythonVisitorContext;
import org.sonar.plugins.python.api.symbols.Symbol;
import org.sonar.plugins.python.api.tree.Tree;
import org.sonar.python.checks.utils.PythonCheckVerifier;

/**
 * Detections whose result is assigned to a tuple, list, starred or subscript target: the engine
 * cannot follow such a target as one symbol, but must still report the call instead of failing the
 * whole scan.
 */
class PycryptodomeAssignmentTargetsTest extends PycryptodomeTestBase {

    PycryptodomeAssignmentTargetsTest() {
        super(DigestContext.class);
    }

    @Test
    void test() {
        PythonCheckVerifier.verify(FIXTURES + "PycryptodomeAssignmentTargetsTestFile.py", this);
    }

    @Override
    void asserts(
            int line,
            @Nonnull IValue<Tree> value,
            @Nonnull List<DetectionStore<PythonCheck, Tree, Symbol, PythonVisitorContext>> children,
            @Nonnull INode root) {
        assertThat(children).isEmpty();
        assertThat(root.getChildren()).containsKey(Digest.class);
    }
}
