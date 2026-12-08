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

import com.ibm.engine.model.context.CipherContext;
import com.ibm.engine.model.factory.AlgorithmFactory;
import com.ibm.engine.model.factory.ModeFactory;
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
 * {@code Crypto.Cipher}: block ciphers with a mode ({@code AES.new(key, AES.MODE_GCM)}), stream
 * ciphers and the RSA encryption schemes PKCS#1 OAEP and PKCS#1 v1.5.
 */
@SuppressWarnings({"java:S2386", "java:S1192"})
public final class PycryptodomeCipher extends DetectionRuleSet<Tree> {

    /** Modules whose {@code new(key, mode, ...)} requires a {@code MODE_*} constant. */
    public static final List<String> BLOCK_CIPHERS =
            List.of("AES", "DES", "DES3", "ARC2", "Blowfish", "CAST");

    /** Modules whose {@code new(...)} takes no mode. */
    public static final List<String> STREAM_CIPHERS =
            List.of("ARC4", "ChaCha20", "Salsa20", "ChaCha20_Poly1305");

    private static IDetectionRule<Tree> blockCipher(@Nonnull String module) {
        return new DetectionRuleBuilder<Tree>()
                .createDetectionRule()
                .forObjectTypes(types("Cipher." + module))
                .forMethods("new")
                .shouldBeDetectedAs(new ValueActionFactory<>(module))
                .withNamedMethodParameter("key", ANY)
                .withNamedMethodParameter("mode", ANY)
                .shouldBeDetectedAs(new ModeFactory<>())
                .asChildOfParameterWithId(-1)
                .buildForContext(new CipherContext(Map.of("kind", "BLOCK_CIPHER")))
                .inBundle(BUNDLE)
                .withoutDependingDetectionRules();
    }

    private static IDetectionRule<Tree> streamCipher(@Nonnull String module) {
        // ChaCha20.new switches to XChaCha20 for a 24-byte nonce, which is only known at
        // runtime, so it is reported as ChaCha20.
        return new DetectionRuleBuilder<Tree>()
                .createDetectionRule()
                .forObjectTypes(types("Cipher." + module))
                .forMethods("new")
                .shouldBeDetectedAs(new ValueActionFactory<>(module))
                .withAnyParameters()
                .buildForContext(new CipherContext(Map.of("kind", "STREAM_CIPHER")))
                .inBundle(BUNDLE)
                .withoutDependingDetectionRules();
    }

    // PKCS1_OAEP.new(key, hashAlgo=None, mgfunc=None, label=b'', randfunc=None)
    private static final IDetectionRule<Tree> PKCS1_OAEP =
            new DetectionRuleBuilder<Tree>()
                    .createDetectionRule()
                    .forObjectTypes(types("Cipher.PKCS1_OAEP"))
                    .forMethods("new")
                    .shouldBeDetectedAs(new ValueActionFactory<>("PKCS1_OAEP"))
                    .withNamedMethodParameter("key", ANY)
                    .withOptionalNamedMethodParameter("hashAlgo", ANY)
                    .shouldBeDetectedAs(new AlgorithmFactory<>())
                    .asChildOfParameterWithId(-1)
                    .buildForContext(new CipherContext(Map.of("kind", "OAEP")))
                    .inBundle(BUNDLE)
                    .withoutDependingDetectionRules();

    // Crypto.Cipher.PKCS1_v1_5.new(key, randfunc=None)
    private static final IDetectionRule<Tree> PKCS1_V1_5 =
            new DetectionRuleBuilder<Tree>()
                    .createDetectionRule()
                    .forObjectTypes(types("Cipher.PKCS1_v1_5"))
                    .forMethods("new")
                    .shouldBeDetectedAs(new ValueActionFactory<>("PKCS1_v1_5"))
                    .withAnyParameters()
                    .buildForContext(new CipherContext(Map.of("kind", "PKCS1")))
                    .inBundle(BUNDLE)
                    .withoutDependingDetectionRules();

    @Nonnull
    @Override
    protected List<IDetectionRule<Tree>> buildRules() {
        final List<IDetectionRule<Tree>> rules = new LinkedList<>();
        BLOCK_CIPHERS.forEach(module -> rules.add(blockCipher(module)));
        STREAM_CIPHERS.forEach(module -> rules.add(streamCipher(module)));
        rules.add(PKCS1_OAEP);
        rules.add(PKCS1_V1_5);
        return rules;
    }
}
