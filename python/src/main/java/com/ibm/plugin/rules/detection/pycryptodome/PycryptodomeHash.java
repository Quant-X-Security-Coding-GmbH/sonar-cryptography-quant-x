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

import com.ibm.engine.model.context.DigestContext;
import com.ibm.engine.model.factory.ValueActionFactory;
import com.ibm.engine.rule.DetectionRuleSet;
import com.ibm.engine.rule.IDetectionRule;
import com.ibm.engine.rule.builder.DetectionRuleBuilder;
import java.util.List;
import javax.annotation.Nonnull;
import org.sonar.plugins.python.api.tree.Tree;

/**
 * {@code Crypto.Hash}: one rule per hash module, matching {@code <module>.new(...)}. The truncated
 * variants of SHA-512 ({@code SHA512.new(truncate="256")}) are resolved during translation.
 */
@SuppressWarnings({"java:S2386", "java:S1192"})
public final class PycryptodomeHash extends DetectionRuleSet<Tree> {

    public static final List<String> HASHES =
            List.of(
                    "MD2",
                    "MD4",
                    "MD5",
                    "SHA", // legacy PyCrypto alias of SHA1
                    "SHA1",
                    "SHA224",
                    "SHA256",
                    "SHA384",
                    "SHA512",
                    "SHA3_224",
                    "SHA3_256",
                    "SHA3_384",
                    "SHA3_512",
                    "SHAKE128",
                    "SHAKE256",
                    "cSHAKE128",
                    "cSHAKE256",
                    "TurboSHAKE128",
                    "TurboSHAKE256",
                    "KangarooTwelve",
                    "TupleHash128",
                    "TupleHash256",
                    "keccak",
                    "BLAKE2b",
                    "BLAKE2s",
                    "RIPEMD", // legacy alias of RIPEMD160
                    "RIPEMD160");

    private static IDetectionRule<Tree> hash(@Nonnull String module) {
        return new DetectionRuleBuilder<Tree>()
                .createDetectionRule()
                .forObjectTypes(types("Hash." + module))
                .forMethods("new")
                .shouldBeDetectedAs(new ValueActionFactory<>(module))
                .withAnyParameters()
                .buildForContext(new DigestContext())
                .inBundle(BUNDLE)
                .withoutDependingDetectionRules();
    }

    @Nonnull
    @Override
    protected List<IDetectionRule<Tree>> buildRules() {
        return HASHES.stream().map(PycryptodomeHash::hash).toList();
    }
}
