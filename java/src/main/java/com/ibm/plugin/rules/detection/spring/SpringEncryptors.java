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

import static com.ibm.plugin.rules.detection.spring.SpringRules.constructor;
import static com.ibm.plugin.rules.detection.spring.SpringRules.method;

import com.ibm.engine.model.context.CipherContext;
import com.ibm.engine.rule.DetectionRuleSet;
import com.ibm.engine.rule.IDetectionRule;
import java.util.List;
import javax.annotation.Nonnull;
import org.sonar.plugins.java.api.tree.Tree;

/**
 * Encryptors of Spring Security Crypto: the {@code Encryptors} factories, the AES encryptors (JCA
 * and Bouncy Castle based) and the RSA encryptors.
 */
public final class SpringEncryptors extends DetectionRuleSet<Tree> {

    @Nonnull
    private static CipherContext context() {
        return new CipherContext();
    }

    @Nonnull
    @Override
    protected List<IDetectionRule<Tree>> buildRules() {
        return List.of(
                method("encrypt.Encryptors", "stronger", context()),
                method("encrypt.Encryptors", "delux", context()),
                method("encrypt.Encryptors", "standard", context()),
                method("encrypt.Encryptors", "text", context()),
                constructor("encrypt.AesBytesEncryptor", context()),
                method("encrypt.AesGcmBytesEncryptor", "withPassword", context()),
                method("encrypt.AesGcmBytesEncryptor", "withSecretKey", context()),
                method("encrypt.AesCbcBytesEncryptor", "withPassword", context()),
                method("encrypt.AesCbcBytesEncryptor", "withSecretKey", context()),
                constructor("encrypt.BouncyCastleAesGcmBytesEncryptor", context()),
                constructor("encrypt.BouncyCastleAesCbcBytesEncryptor", context()),
                constructor("encrypt.RsaSecretEncryptor", context()),
                constructor("encrypt.RsaRawEncryptor", context()));
    }
}
