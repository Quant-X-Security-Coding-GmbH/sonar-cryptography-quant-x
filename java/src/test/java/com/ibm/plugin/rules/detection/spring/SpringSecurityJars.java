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

import java.io.File;
import java.util.Collection;
import java.util.List;

/**
 * The jars the Spring Security Crypto tests put on the verifier classpath. Spring Security is
 * Apache 2.0, so the jar is checked in like Bouncy Castle's ({@code BouncyCastleJars}) rather than
 * fetched like dcm4che's. Bouncy Castle comes along because the {@code BouncyCastleAes*} encryptors
 * and {@code Argon2PasswordEncoder} are built on it.
 *
 * <p>From https://repo1.maven.org/maven2/org/springframework/security/spring-security-crypto/7.2.0/
 * (SHA-1 checked against Maven Central's; SHA-256
 * 0f9cd21b8f739e29f447ce3eebf25d40b9d4ae22f13b3e34fae89b26ef4d93d9).
 */
public final class SpringSecurityJars {

    private SpringSecurityJars() {
        // utility
    }

    public static final Collection<File> springSecurityCrypto720Jars =
            List.of(
                    new File("src/test/resources/test-jars/spring-security-crypto-7.2.0.jar"),
                    new File("src/test/resources/test-jars/bcprov-jdk18on-1.80.jar"));

    public static final Collection<File> latestJars = springSecurityCrypto720Jars;
}
