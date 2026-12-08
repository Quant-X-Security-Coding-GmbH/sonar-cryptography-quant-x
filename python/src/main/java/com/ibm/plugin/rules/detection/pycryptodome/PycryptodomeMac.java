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

import static com.ibm.engine.detection.MethodMatcher.ANY;
import static com.ibm.plugin.rules.detection.pycryptodome.PycryptodomeModules.BUNDLE;
import static com.ibm.plugin.rules.detection.pycryptodome.PycryptodomeModules.types;

import com.ibm.engine.model.context.MacContext;
import com.ibm.engine.model.factory.AlgorithmFactory;
import com.ibm.engine.model.factory.ValueActionFactory;
import com.ibm.engine.rule.DetectionRuleSet;
import com.ibm.engine.rule.IDetectionRule;
import com.ibm.engine.rule.builder.DetectionRuleBuilder;
import java.util.List;
import java.util.Map;
import javax.annotation.Nonnull;
import org.sonar.plugins.python.api.tree.Tree;

/**
 * MACs in {@code Crypto.Hash}: HMAC (digest from {@code digestmod}, MD5 when absent), CMAC (cipher
 * from {@code ciphermod}), Poly1305 (cipher from {@code cipher}) and KMAC128/256.
 */
@SuppressWarnings("java:S1192")
public final class PycryptodomeMac extends DetectionRuleSet<Tree> {

    // HMAC.new(key, msg=b"", digestmod=None)
    private static final IDetectionRule<Tree> HMAC =
            new DetectionRuleBuilder<Tree>()
                    .createDetectionRule()
                    .forObjectTypes(types("Hash.HMAC"))
                    .forMethods("new")
                    .shouldBeDetectedAs(new ValueActionFactory<>("HMAC"))
                    .withNamedMethodParameter("key", ANY)
                    .withOptionalNamedMethodParameter("msg", ANY)
                    .withOptionalNamedMethodParameter("digestmod", ANY)
                    .shouldBeDetectedAs(new AlgorithmFactory<>())
                    .asChildOfParameterWithId(-1)
                    .buildForContext(new MacContext(Map.of("kind", "hmac")))
                    .inBundle(BUNDLE)
                    .withoutDependingDetectionRules();

    // CMAC.new(key, msg=None, ciphermod=None, cipher_params=None, mac_len=None,
    // update_after_digest)
    private static final IDetectionRule<Tree> CMAC =
            new DetectionRuleBuilder<Tree>()
                    .createDetectionRule()
                    .forObjectTypes(types("Hash.CMAC"))
                    .forMethods("new")
                    .shouldBeDetectedAs(new ValueActionFactory<>("CMAC"))
                    .withNamedMethodParameter("key", ANY)
                    .withOptionalNamedMethodParameter("msg", ANY)
                    .withOptionalNamedMethodParameter("ciphermod", ANY)
                    .shouldBeDetectedAs(new AlgorithmFactory<>())
                    .asChildOfParameterWithId(-1)
                    .buildForContext(new MacContext(Map.of("kind", "cmac")))
                    .inBundle(BUNDLE)
                    .withoutDependingDetectionRules();

    // Poly1305.new(key=, cipher=, nonce=None, data=None); keyword-only in PyCryptodome
    private static final IDetectionRule<Tree> POLY1305 =
            new DetectionRuleBuilder<Tree>()
                    .createDetectionRule()
                    .forObjectTypes(types("Hash.Poly1305"))
                    .forMethods("new")
                    .shouldBeDetectedAs(new ValueActionFactory<>("Poly1305"))
                    .withOptionalNamedMethodParameter("cipher", ANY)
                    .shouldBeDetectedAs(new AlgorithmFactory<>())
                    .asChildOfParameterWithId(-1)
                    .buildForContext(new MacContext(Map.of("kind", "poly1305")))
                    .inBundle(BUNDLE)
                    .withoutDependingDetectionRules();

    private static IDetectionRule<Tree> kmac(@Nonnull String module) {
        return new DetectionRuleBuilder<Tree>()
                .createDetectionRule()
                .forObjectTypes(types("Hash." + module))
                .forMethods("new")
                .shouldBeDetectedAs(new ValueActionFactory<>(module))
                .withAnyParameters()
                .buildForContext(new MacContext(Map.of("kind", "kmac")))
                .inBundle(BUNDLE)
                .withoutDependingDetectionRules();
    }

    @Nonnull
    @Override
    protected List<IDetectionRule<Tree>> buildRules() {
        return List.of(HMAC, CMAC, POLY1305, kmac("KMAC128"), kmac("KMAC256"));
    }
}
