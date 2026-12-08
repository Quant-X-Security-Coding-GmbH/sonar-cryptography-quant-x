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

import com.ibm.engine.model.context.KeyDerivationFunctionContext;
import com.ibm.engine.rule.DetectionRuleSet;
import com.ibm.engine.rule.IDetectionRule;
import java.util.List;
import javax.annotation.Nonnull;
import org.sonar.plugins.java.api.tree.Tree;

/**
 * Password encoders of Spring Security Crypto: bcrypt, Argon2, scrypt, PBKDF2, the digest-based
 * legacy encoders, and the delegating encoder, which is reported as the encoder it encodes with.
 */
public final class SpringPasswordEncoders extends DetectionRuleSet<Tree> {

    @Nonnull
    private static KeyDerivationFunctionContext context() {
        return new KeyDerivationFunctionContext();
    }

    @Nonnull
    @Override
    protected List<IDetectionRule<Tree>> buildRules() {
        return List.of(
                constructor("bcrypt.BCryptPasswordEncoder", context()),
                method("bcrypt.BCrypt", "gensalt", context()),
                method("bcrypt.BCrypt", "hashpw", context()),
                method("bcrypt.BCrypt", "checkpw", context()),
                constructor("argon2.Argon2PasswordEncoder", context()),
                method("argon2.Argon2PasswordEncoder", "defaultsForSpringSecurity_v5_2", context()),
                method("argon2.Argon2PasswordEncoder", "defaultsForSpringSecurity_v5_8", context()),
                constructor("scrypt.SCryptPasswordEncoder", context()),
                method("scrypt.SCryptPasswordEncoder", "defaultsForSpringSecurity_v4_1", context()),
                method("scrypt.SCryptPasswordEncoder", "defaultsForSpringSecurity_v5_8", context()),
                constructor("password.Pbkdf2PasswordEncoder", context()),
                method(
                        "password.Pbkdf2PasswordEncoder",
                        "defaultsForSpringSecurity_v5_5",
                        context()),
                method(
                        "password.Pbkdf2PasswordEncoder",
                        "defaultsForSpringSecurity_v5_8",
                        context()),
                constructor("password.StandardPasswordEncoder", context()),
                constructor("password.MessageDigestPasswordEncoder", context()),
                constructor("password.LdapShaPasswordEncoder", context()),
                constructor("password.Md4PasswordEncoder", context()),
                constructor("password.DelegatingPasswordEncoder", context()),
                method(
                        "factory.PasswordEncoderFactories",
                        "createDelegatingPasswordEncoder",
                        context()));
    }
}
