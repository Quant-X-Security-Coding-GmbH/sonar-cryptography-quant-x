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

import com.ibm.engine.rule.IBundle;
import javax.annotation.Nonnull;

/**
 * Shared constants for the PyCryptodome rules. PyCryptodome is published as two packages with the
 * same API: {@code pycryptodome} (top-level package {@code Crypto}) and {@code pycryptodomex}
 * (top-level package {@code Cryptodome}). Every rule therefore matches both prefixes.
 */
public final class PycryptodomeModules {

    public static final String BUNDLE_IDENTIFIER = "PyCryptodome";

    /** Bundle shared by all PyCryptodome rules; the translator dispatches on its identifier. */
    public static final IBundle BUNDLE = () -> BUNDLE_IDENTIFIER;

    private static final String[] ROOT_PACKAGES = {"Crypto", "Cryptodome"};

    private PycryptodomeModules() {
        // constants only
    }

    /**
     * Returns the object types of a PyCryptodome module under both top-level packages, e.g. {@code
     * types("Cipher.AES")} returns {@code Crypto.Cipher.AES} and {@code Cryptodome.Cipher.AES}.
     */
    @Nonnull
    public static String[] types(@Nonnull String module) {
        final String[] types = new String[ROOT_PACKAGES.length];
        for (int i = 0; i < ROOT_PACKAGES.length; i++) {
            types[i] = ROOT_PACKAGES[i] + "." + module;
        }
        return types;
    }
}
