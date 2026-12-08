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

import static com.ibm.plugin.rules.detection.pycryptodome.PycryptodomeModules.BUNDLE;
import static com.ibm.plugin.rules.detection.pycryptodome.PycryptodomeModules.types;

import com.ibm.engine.model.context.SignatureContext;
import com.ibm.engine.model.factory.ValueActionFactory;
import com.ibm.engine.rule.DetectionRuleSet;
import com.ibm.engine.rule.IDetectionRule;
import com.ibm.engine.rule.builder.DetectionRuleBuilder;
import java.util.List;
import javax.annotation.Nonnull;
import org.sonar.plugins.python.api.tree.Tree;

/**
 * {@code Crypto.Signature}: {@code pkcs1_15}, {@code pss}, {@code DSS}, {@code eddsa}, and the
 * legacy PyCrypto modules {@code PKCS1_v1_5} and {@code PKCS1_PSS}.
 */
public final class PycryptodomeSignature extends DetectionRuleSet<Tree> {

    public static final List<String> SCHEMES =
            List.of("pkcs1_15", "PKCS1_v1_5", "pss", "PKCS1_PSS", "DSS", "eddsa");

    private static IDetectionRule<Tree> scheme(@Nonnull String module) {
        return new DetectionRuleBuilder<Tree>()
                .createDetectionRule()
                .forObjectTypes(types("Signature." + module))
                .forMethods("new")
                .shouldBeDetectedAs(new ValueActionFactory<>(module))
                .withAnyParameters()
                .buildForContext(new SignatureContext())
                .inBundle(BUNDLE)
                .withoutDependingDetectionRules();
    }

    @Nonnull
    @Override
    protected List<IDetectionRule<Tree>> buildRules() {
        return SCHEMES.stream().map(PycryptodomeSignature::scheme).toList();
    }
}
