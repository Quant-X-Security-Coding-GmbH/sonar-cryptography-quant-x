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
import com.ibm.engine.model.context.DetectionContext;
import com.ibm.mapper.model.INode;
import com.ibm.plugin.TestBase;
import java.util.List;
import javax.annotation.Nonnull;
import org.sonar.plugins.python.api.PythonCheck;
import org.sonar.plugins.python.api.PythonVisitorContext;
import org.sonar.plugins.python.api.symbols.Symbol;
import org.sonar.plugins.python.api.tree.Tree;

/**
 * The fixtures' {@code # Noncompliant {{(Kind) name}}} comments assert the translated root node of
 * every finding, and that nothing else is reported. The tests add the checks those messages cannot
 * express: the bundle and context of each finding, and the children that carry defaults and
 * detected parameters.
 */
abstract class PycryptodomeTestBase extends TestBase {

    static final String FIXTURES = "src/test/files/rules/detection/pycryptodome/";

    private final Class<?>[] expectedContexts;

    @SafeVarargs
    PycryptodomeTestBase(@Nonnull Class<? extends DetectionContext>... expectedContexts) {
        this.expectedContexts = expectedContexts;
    }

    @Override
    public final void asserts(
            int findingId,
            @Nonnull DetectionStore<PythonCheck, Tree, Symbol, PythonVisitorContext> detectionStore,
            @Nonnull List<INode> nodes) {
        assertThat(detectionStore.getDetectionRule().bundle().getIdentifier())
                .isEqualTo(PycryptodomeModules.BUNDLE_IDENTIFIER);
        assertThat(detectionStore.getDetectionValueContext()).isInstanceOfAny(expectedContexts);
        assertThat(detectionStore.getDetectionValues()).hasSize(1);
        assertThat(nodes).hasSize(1);

        final IValue<Tree> value = detectionStore.getDetectionValues().get(0);
        final int line = value.getLocation().firstToken().line();
        asserts(line, value, detectionStore.getChildren(), nodes.get(0));
    }

    /**
     * @param line line of the finding in the fixture
     * @param value the rule's top-level value (module or function name, or key action)
     * @param children stores of the parameters captured below it
     * @param root the translated root node
     */
    abstract void asserts(
            int line,
            @Nonnull IValue<Tree> value,
            @Nonnull List<DetectionStore<PythonCheck, Tree, Symbol, PythonVisitorContext>> children,
            @Nonnull INode root);

    @Nonnull
    static INode child(@Nonnull INode node, @Nonnull Class<? extends INode> kind) {
        final INode child = node.getChildren().get(kind);
        assertThat(child).as("%s under %s", kind.getSimpleName(), node.asString()).isNotNull();
        return child;
    }

    @Nonnull
    static String capturedParameter(
            @Nonnull
                    List<DetectionStore<PythonCheck, Tree, Symbol, PythonVisitorContext>>
                            children) {
        assertThat(children).hasSize(1);
        assertThat(children.get(0).getDetectionValues()).hasSize(1);
        return children.get(0).getDetectionValues().get(0).asString();
    }
}
