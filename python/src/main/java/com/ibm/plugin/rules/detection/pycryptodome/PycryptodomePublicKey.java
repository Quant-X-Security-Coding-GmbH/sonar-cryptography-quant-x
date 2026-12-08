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

import com.ibm.engine.model.KeyAction;
import com.ibm.engine.model.Size;
import com.ibm.engine.model.context.PrivateKeyContext;
import com.ibm.engine.model.context.PublicKeyContext;
import com.ibm.engine.model.factory.KeyActionFactory;
import com.ibm.engine.model.factory.KeySizeFactory;
import com.ibm.engine.model.factory.ValueActionFactory;
import com.ibm.engine.rule.DetectionRuleSet;
import com.ibm.engine.rule.IDetectionRule;
import com.ibm.engine.rule.builder.DetectionRuleBuilder;
import java.util.LinkedList;
import java.util.List;
import java.util.Map;
import javax.annotation.Nonnull;
import org.sonar.plugins.python.api.tree.Tree;

/**
 * {@code Crypto.PublicKey}: key generation ({@code generate}) with its key size or curve, and key
 * loading ({@code import_key}, {@code importKey}, {@code construct}) for RSA, DSA, ECC and ElGamal.
 * A generated key is reported as a private key; a loaded key may be public or private, so only its
 * algorithm is reported.
 */
@SuppressWarnings("java:S1192")
public final class PycryptodomePublicKey extends DetectionRuleSet<Tree> {

    private static final List<String> LOADING_METHODS =
            List.of("import_key", "importKey", "construct");

    // RSA.generate(bits, randfunc=None, e=65537), DSA.generate(bits, randfunc=None, domain=None),
    // ElGamal.generate(bits, randfunc)
    private static IDetectionRule<Tree> generateWithBits(@Nonnull String module) {
        return new DetectionRuleBuilder<Tree>()
                .createDetectionRule()
                .forObjectTypes(types("PublicKey." + module))
                .forMethods("generate")
                .shouldBeDetectedAs(new KeyActionFactory<>(KeyAction.Action.GENERATION))
                .withNamedMethodParameter("bits", ANY)
                .shouldBeDetectedAs(new KeySizeFactory<>(Size.UnitType.BIT))
                .asChildOfParameterWithId(-1)
                .buildForContext(new PrivateKeyContext(Map.of("algorithm", module)))
                .inBundle(BUNDLE)
                .withoutDependingDetectionRules();
    }

    // ECC.generate(**kwargs): the keyword-only curve decides the algorithm (EC, Ed25519, ...), so
    // the translation reads it from the call instead of reporting it as a separate value
    private static final IDetectionRule<Tree> ECC_GENERATE =
            new DetectionRuleBuilder<Tree>()
                    .createDetectionRule()
                    .forObjectTypes(types("PublicKey.ECC"))
                    .forMethods("generate")
                    .shouldBeDetectedAs(new KeyActionFactory<>(KeyAction.Action.GENERATION))
                    .withAnyParameters()
                    .buildForContext(new PrivateKeyContext(Map.of("algorithm", "ECC")))
                    .inBundle(BUNDLE)
                    .withoutDependingDetectionRules();

    private static IDetectionRule<Tree> load(@Nonnull String module, @Nonnull String method) {
        return new DetectionRuleBuilder<Tree>()
                .createDetectionRule()
                .forObjectTypes(types("PublicKey." + module))
                .forMethods(method)
                .shouldBeDetectedAs(new ValueActionFactory<>(module))
                .withAnyParameters()
                .buildForContext(new PublicKeyContext(Map.of("algorithm", module)))
                .inBundle(BUNDLE)
                .withoutDependingDetectionRules();
    }

    @Nonnull
    @Override
    protected List<IDetectionRule<Tree>> buildRules() {
        final List<IDetectionRule<Tree>> rules = new LinkedList<>();
        for (String module : List.of("RSA", "DSA", "ElGamal")) {
            rules.add(generateWithBits(module));
        }
        rules.add(ECC_GENERATE);
        for (String module : List.of("RSA", "DSA", "ECC")) {
            for (String method : LOADING_METHODS) {
                rules.add(load(module, method));
            }
        }
        rules.add(load("ElGamal", "construct"));
        return rules;
    }
}
