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
import com.ibm.mapper.model.IPrimitive;
import com.ibm.mapper.model.NumberOfIterations;
import com.ibm.mapper.model.PasswordBasedKeyDerivationFunction;
import com.ibm.mapper.model.SaltLength;
import com.ibm.mapper.model.TagLength;
import com.ibm.mapper.utils.DetectionLocation;
import java.util.Optional;
import javax.annotation.Nonnull;
import javax.annotation.Nullable;

/**
 * <h2>{@value #NAME}</h2>
 *
 * <p>Memory-hard password hashing function, winner of the Password Hashing Competition, in the
 * variants Argon2d, Argon2i and Argon2id. The name follows the CycloneDX pattern {@code
 * Argon2(id|i|d)[-{memoryKiB}][-{passes}][-{parallelism}][-{saltLenBytes}][-{secretLenBytes}]
 * [-{associatedDataLenBytes}][-{tagLenBytes}]}: each parameter is only appended when all the
 * parameters before it are known, so e.g. {@code Argon2id-65536-3-4-16}. The number of passes is
 * kept as {@link NumberOfIterations}; the salt length and the tag (output) length can be added as
 * {@link SaltLength} and {@link TagLength}, in bits like everywhere in the model (the name shows
 * the salt length in bytes, as the pattern requires).
 *
 * <h3>Specification</h3>
 *
 * <ul>
 *   <li>https://doi.org/10.17487/RFC9106
 *   <li>https://en.wikipedia.org/wiki/Argon2
 * </ul>
 *
 * <h3>Other Names and Related Standards</h3>
 *
 * <ul>
 *   <li>RFC 9106
 * </ul>
 */
public final class Argon2 extends Algorithm implements PasswordBasedKeyDerivationFunction {
    private static final String NAME = "Argon2";

    public enum Variant {
        D("d"),
        I("i"),
        ID("id");

        @Nonnull private final String suffix;

        Variant(@Nonnull String suffix) {
            this.suffix = suffix;
        }

        @Nonnull
        public String suffix() {
            return suffix;
        }
    }

    @Nonnull private final Variant variant;
    @Nullable private final Integer memoryKiB;
    @Nullable private final Integer parallelism;

    public Argon2(@Nonnull Variant variant, @Nonnull DetectionLocation detectionLocation) {
        super(NAME + variant.suffix(), PasswordBasedKeyDerivationFunction.class, detectionLocation);
        this.variant = variant;
        this.memoryKiB = null;
        this.parallelism = null;
    }

    /**
     * @param memoryKiB memory size m, in kibibytes
     * @param passes number of passes t
     * @param parallelism degree of parallelism p
     */
    public Argon2(
            @Nonnull Variant variant,
            int memoryKiB,
            int passes,
            int parallelism,
            @Nonnull DetectionLocation detectionLocation) {
        super(NAME + variant.suffix(), PasswordBasedKeyDerivationFunction.class, detectionLocation);
        this.variant = variant;
        this.memoryKiB = memoryKiB;
        this.parallelism = parallelism;
        this.put(new NumberOfIterations(passes, detectionLocation));
    }

    public Argon2(@Nonnull final Class<? extends IPrimitive> asKind, @Nonnull Argon2 argon2) {
        super(argon2, asKind);
        this.variant = argon2.variant;
        this.memoryKiB = argon2.memoryKiB;
        this.parallelism = argon2.parallelism;
    }

    @Nonnull
    public Variant getVariant() {
        return variant;
    }

    @Nonnull
    public Optional<Integer> getMemoryKiB() {
        return Optional.ofNullable(memoryKiB);
    }

    @Nonnull
    public Optional<Integer> getParallelism() {
        return Optional.ofNullable(parallelism);
    }

    @Override
    public @Nonnull String asString() {
        final StringBuilder sb = new StringBuilder(this.name);
        final Optional<INode> passes = this.hasChildOfType(NumberOfIterations.class);
        if (memoryKiB == null || parallelism == null || passes.isEmpty()) {
            return sb.toString();
        }
        sb.append('-').append(memoryKiB);
        sb.append('-').append(passes.get().asString());
        sb.append('-').append(parallelism);
        // secretLenBytes and associatedDataLenBytes are never known, so tagLenBytes cannot follow
        this.hasChildOfType(SaltLength.class)
                .map(SaltLength.class::cast)
                .ifPresent(saltLength -> sb.append('-').append(saltLength.getValue() / 8));
        return sb.toString();
    }
}
