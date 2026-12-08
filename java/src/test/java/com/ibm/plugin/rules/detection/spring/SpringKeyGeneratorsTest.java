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

class SpringKeyGeneratorsTest extends TestBase {

    private final List<String> found = new ArrayList<>();

    protected SpringKeyGeneratorsTest() {
        super(RuleSets.rulesOf(SpringKeyGenerators.class));
    }

    @Test
    void test() {
        CheckVerifier.newVerifier()
                .onFile("src/test/files/rules/detection/spring/SpringKeyGeneratorsTestFile.java")
                .withChecks(this)
                .withClassPath(SpringSecurityJars.latestJars)
                .verifyIssues();
        assertThat(found)
                .containsExactly(
                        // org.springframework.security.crypto.keygen.KeyGenerators.secureRandom()
                        "PseudorandomNumberGenerator=PRNG[Generate=GENERATE]",
                        // org.springframework.security.crypto.keygen.KeyGenerators.string()
                        "PseudorandomNumberGenerator=PRNG[Generate=GENERATE]",
                        // new
                        // org.springframework.security.crypto.keygen.Base64StringKeyGenerator(32)
                        "PseudorandomNumberGenerator=PRNG[Generate=GENERATE]");
    }

    /** Renders a node and its children as {@code Kind=value[children]}, children sorted. */
    static String render(@Nonnull INode node) {
        String self = node.getKind().getSimpleName() + "=" + node.asString();
        List<String> children =
                node.getChildren().values().stream()
                        .map(SpringKeyGeneratorsTest::render)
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
