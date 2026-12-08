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

import com.ibm.engine.model.context.DetectionContext;
import com.ibm.engine.model.factory.ValueActionFactory;
import com.ibm.engine.rule.IBundle;
import com.ibm.engine.rule.IDetectionRule;
import com.ibm.engine.rule.builder.DetectionRuleBuilder;
import javax.annotation.Nonnull;
import org.sonar.plugins.java.api.tree.Tree;

/**
 * Builds the Spring Security Crypto rules. Every rule matches one constructor or static method with
 * any arguments and reports a {@link com.ibm.engine.model.ValueAction}: the class's simple name for
 * a constructor ({@code BCryptPasswordEncoder}), {@code Class.method} for a method ({@code
 * Encryptors.stronger}). The overloads differ in which parameters they take, and the defaults of
 * those they omit are what the algorithm is made of (the strength of {@code new
 * BCryptPasswordEncoder()}, the mode of {@code new AesBytesEncryptor(password, salt)}), so the
 * translation ({@code SpringTranslator}) reads the arguments from the call rather than the rules
 * capturing them one overload at a time.
 */
public final class SpringRules {

    public static final String BUNDLE_IDENTIFIER = "Spring";

    public static final IBundle BUNDLE = () -> BUNDLE_IDENTIFIER;

    static final String PACKAGE = "org.springframework.security.crypto.";

    private SpringRules() {
        // utility
    }

    /** {@code new <type>(...)}, reported as the type's simple name. */
    @Nonnull
    static IDetectionRule<Tree> constructor(
            @Nonnull String type, @Nonnull DetectionContext context) {
        return new DetectionRuleBuilder<Tree>()
                .createDetectionRule()
                .forObjectExactTypes(PACKAGE + type)
                .forConstructor()
                .shouldBeDetectedAs(new ValueActionFactory<>(simpleName(type)))
                .withAnyParameters()
                .buildForContext(context)
                .inBundle(BUNDLE)
                .withoutDependingDetectionRules();
    }

    /** {@code <type>.<method>(...)}, reported as {@code SimpleName.method}. */
    @Nonnull
    static IDetectionRule<Tree> method(
            @Nonnull String type, @Nonnull String method, @Nonnull DetectionContext context) {
        return new DetectionRuleBuilder<Tree>()
                .createDetectionRule()
                .forObjectExactTypes(PACKAGE + type)
                .forMethods(method)
                .shouldBeDetectedAs(new ValueActionFactory<>(simpleName(type) + "." + method))
                .withAnyParameters()
                .buildForContext(context)
                .inBundle(BUNDLE)
                .withoutDependingDetectionRules();
    }

    @Nonnull
    private static String simpleName(@Nonnull String type) {
        return type.substring(type.lastIndexOf('.') + 1);
    }
}
