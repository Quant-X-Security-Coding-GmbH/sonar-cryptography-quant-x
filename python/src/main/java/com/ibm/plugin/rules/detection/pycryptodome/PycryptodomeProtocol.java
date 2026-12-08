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

import com.ibm.engine.model.context.KeyAgreementContext;
import com.ibm.engine.model.context.KeyDerivationFunctionContext;
import com.ibm.engine.model.context.ProtocolContext;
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
 * {@code Crypto.Protocol}: the key derivation functions of {@code KDF}, {@code DH.key_agreement},
 * {@code HPKE.new} and {@code SecretSharing.Shamir}.
 */
@SuppressWarnings("java:S1192")
public final class PycryptodomeProtocol extends DetectionRuleSet<Tree> {

    private static final String KDF = "Protocol.KDF";

    // PBKDF1(password, salt, dkLen, count=1000, hashAlgo=None); SHA1 when hashAlgo is absent
    private static final IDetectionRule<Tree> PBKDF1 =
            new DetectionRuleBuilder<Tree>()
                    .createDetectionRule()
                    .forObjectTypes(types(KDF))
                    .forMethods("PBKDF1")
                    .shouldBeDetectedAs(new ValueActionFactory<>("PBKDF1"))
                    .withNamedMethodParameter("password", ANY)
                    .withNamedMethodParameter("salt", ANY)
                    .withOptionalNamedMethodParameter("dkLen", ANY)
                    .withOptionalNamedMethodParameter("count", ANY)
                    .withOptionalNamedMethodParameter("hashAlgo", ANY)
                    .shouldBeDetectedAs(new AlgorithmFactory<>())
                    .asChildOfParameterWithId(-1)
                    .buildForContext(new KeyDerivationFunctionContext(Map.of("kind", "pbkdf1")))
                    .inBundle(BUNDLE)
                    .withoutDependingDetectionRules();

    // PBKDF2(password, salt, dkLen=16, count=1000, prf=None, hmac_hash_module=None);
    // HMAC-SHA1 when neither prf nor hmac_hash_module is given
    private static final IDetectionRule<Tree> PBKDF2 =
            new DetectionRuleBuilder<Tree>()
                    .createDetectionRule()
                    .forObjectTypes(types(KDF))
                    .forMethods("PBKDF2")
                    .shouldBeDetectedAs(new ValueActionFactory<>("PBKDF2"))
                    .withNamedMethodParameter("password", ANY)
                    .withNamedMethodParameter("salt", ANY)
                    .withOptionalNamedMethodParameter("dkLen", ANY)
                    .withOptionalNamedMethodParameter("count", ANY)
                    .withOptionalNamedMethodParameter("prf", ANY)
                    .withOptionalNamedMethodParameter("hmac_hash_module", ANY)
                    .shouldBeDetectedAs(new AlgorithmFactory<>())
                    .asChildOfParameterWithId(-1)
                    .buildForContext(new KeyDerivationFunctionContext(Map.of("kind", "pbkdf2")))
                    .inBundle(BUNDLE)
                    .withoutDependingDetectionRules();

    // HKDF(master, key_len, salt, hashmod, num_keys=1, context=None)
    private static final IDetectionRule<Tree> HKDF =
            new DetectionRuleBuilder<Tree>()
                    .createDetectionRule()
                    .forObjectTypes(types(KDF))
                    .forMethods("HKDF")
                    .shouldBeDetectedAs(new ValueActionFactory<>("HKDF"))
                    .withNamedMethodParameter("master", ANY)
                    .withNamedMethodParameter("key_len", ANY)
                    .withNamedMethodParameter("salt", ANY)
                    .withNamedMethodParameter("hashmod", ANY)
                    .shouldBeDetectedAs(new AlgorithmFactory<>())
                    .asChildOfParameterWithId(-1)
                    .buildForContext(new KeyDerivationFunctionContext(Map.of("kind", "hkdf")))
                    .inBundle(BUNDLE)
                    .withoutDependingDetectionRules();

    // scrypt, bcrypt, bcrypt_check and SP800_108_Counter carry no algorithm parameter
    private static IDetectionRule<Tree> kdf(@Nonnull String function) {
        return new DetectionRuleBuilder<Tree>()
                .createDetectionRule()
                .forObjectTypes(types(KDF))
                .forMethods(function)
                .shouldBeDetectedAs(new ValueActionFactory<>(function))
                .withAnyParameters()
                .buildForContext(new KeyDerivationFunctionContext())
                .inBundle(BUNDLE)
                .withoutDependingDetectionRules();
    }

    // DH.key_agreement(static_priv=, static_pub=, eph_priv=, eph_pub=, kdf=): ECC keys only
    private static final IDetectionRule<Tree> KEY_AGREEMENT =
            new DetectionRuleBuilder<Tree>()
                    .createDetectionRule()
                    .forObjectTypes(types("Protocol.DH"))
                    .forMethods("key_agreement")
                    .shouldBeDetectedAs(new ValueActionFactory<>("key_agreement"))
                    .withAnyParameters()
                    .buildForContext(new KeyAgreementContext())
                    .inBundle(BUNDLE)
                    .withoutDependingDetectionRules();

    // HPKE.new(*, receiver_key, aead_id, enc=None, sender_key=None, psk=None, info=None)
    private static final IDetectionRule<Tree> HPKE =
            new DetectionRuleBuilder<Tree>()
                    .createDetectionRule()
                    .forObjectTypes(types("Protocol.HPKE"))
                    .forMethods("new")
                    .shouldBeDetectedAs(new ValueActionFactory<>("HPKE"))
                    .withOptionalNamedMethodParameter("aead_id", ANY)
                    .shouldBeDetectedAs(new AlgorithmFactory<>())
                    .asChildOfParameterWithId(-1)
                    .buildForContext(new ProtocolContext(Map.of("kind", "hpke")))
                    .inBundle(BUNDLE)
                    .withoutDependingDetectionRules();

    // SecretSharing.Shamir.split(k, n, secret, ssss=False) / combine(shares, ssss=False)
    private static final IDetectionRule<Tree> SHAMIR =
            new DetectionRuleBuilder<Tree>()
                    .createDetectionRule()
                    .forObjectTypes(types("Protocol.SecretSharing.Shamir"))
                    .forMethods("split", "combine")
                    .shouldBeDetectedAs(new ValueActionFactory<>("Shamir"))
                    .withAnyParameters()
                    .buildForContext(new ProtocolContext(Map.of("kind", "secret-sharing")))
                    .inBundle(BUNDLE)
                    .withoutDependingDetectionRules();

    @Nonnull
    @Override
    protected List<IDetectionRule<Tree>> buildRules() {
        return List.of(
                PBKDF1,
                PBKDF2,
                HKDF,
                kdf("scrypt"),
                kdf("bcrypt"),
                kdf("bcrypt_check"),
                kdf("SP800_108_Counter"),
                KEY_AGREEMENT,
                HPKE,
                SHAMIR);
    }
}
