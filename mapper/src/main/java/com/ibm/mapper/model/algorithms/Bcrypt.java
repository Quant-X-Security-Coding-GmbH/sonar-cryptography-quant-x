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
package com.ibm.mapper.model.algorithms;

import com.ibm.mapper.model.Algorithm;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.ParameterSetIdentifier;
import com.ibm.mapper.model.PasswordBasedKeyDerivationFunction;
import com.ibm.mapper.utils.DetectionLocation;
import java.util.Optional;
import javax.annotation.Nonnull;

/**
 * <h2>{@value #NAME}</h2>
 *
 * <p>Password hashing function based on the Blowfish key schedule. Its cost parameter is the base-2
 * logarithm of the number of key expansion rounds; it is kept as the parameter set identifier, so
 * the name follows the CycloneDX pattern {@code bcrypt[-{cost}]}, e.g. {@code bcrypt-12}.
 *
 * <h3>Specification</h3>
 *
 * <ul>
 *   <li>https://www.usenix.org/legacy/events/usenix99/provos/provos.pdf
 *   <li>https://en.wikipedia.org/wiki/Bcrypt
 * </ul>
 *
 * <h3>Other Names and Related Standards</h3>
 *
 * <ul>
 *   <li>A Future-Adaptable Password Scheme (Provos, Mazières, 1999)
 *   <li>$2a$, $2b$, $2y$ (modular crypt format prefixes)
 * </ul>
 */
public final class Bcrypt extends Algorithm implements PasswordBasedKeyDerivationFunction {
    private static final String NAME = "bcrypt";

    public Bcrypt(@Nonnull DetectionLocation detectionLocation) {
        super(NAME, PasswordBasedKeyDerivationFunction.class, detectionLocation);
    }

    /**
     * @param cost the cost (log rounds), 4 to 31
     */
    public Bcrypt(int cost, @Nonnull DetectionLocation detectionLocation) {
        this(detectionLocation);
        this.put(new ParameterSetIdentifier(String.valueOf(cost), detectionLocation));
    }

    @Override
    public @Nonnull String asString() {
        final Optional<INode> cost = this.hasChildOfType(ParameterSetIdentifier.class);
        return cost.map(node -> this.name + "-" + node.asString()).orElse(this.name);
    }
}
