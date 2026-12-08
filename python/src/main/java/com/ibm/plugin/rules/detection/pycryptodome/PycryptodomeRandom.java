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

import com.ibm.engine.model.context.PRNGContext;
import com.ibm.engine.model.factory.ValueActionFactory;
import com.ibm.engine.rule.DetectionRuleSet;
import com.ibm.engine.rule.IDetectionRule;
import com.ibm.engine.rule.builder.DetectionRuleBuilder;
import java.util.List;
import javax.annotation.Nonnull;
import org.sonar.plugins.python.api.tree.Tree;

/** {@code Crypto.Random}: {@code get_random_bytes}, {@code new} and {@code Random.random.*}. */
public final class PycryptodomeRandom extends DetectionRuleSet<Tree> {

    private static final IDetectionRule<Tree> RANDOM =
            new DetectionRuleBuilder<Tree>()
                    .createDetectionRule()
                    .forObjectTypes(types("Random"))
                    .forMethods("get_random_bytes", "new")
                    .shouldBeDetectedAs(new ValueActionFactory<>("Random"))
                    .withAnyParameters()
                    .buildForContext(new PRNGContext())
                    .inBundle(BUNDLE)
                    .withoutDependingDetectionRules();

    private static final IDetectionRule<Tree> RANDOM_MODULE =
            new DetectionRuleBuilder<Tree>()
                    .createDetectionRule()
                    .forObjectTypes(types("Random.random"))
                    .forMethods(
                            "getrandbits", "randrange", "randint", "choice", "shuffle", "sample")
                    .shouldBeDetectedAs(new ValueActionFactory<>("Random"))
                    .withAnyParameters()
                    .buildForContext(new PRNGContext())
                    .inBundle(BUNDLE)
                    .withoutDependingDetectionRules();

    @Nonnull
    @Override
    protected List<IDetectionRule<Tree>> buildRules() {
        return List.of(RANDOM, RANDOM_MODULE);
    }
}
