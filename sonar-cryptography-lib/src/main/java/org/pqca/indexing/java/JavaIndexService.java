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
package org.pqca.indexing.java;

import jakarta.annotation.Nonnull;
import java.io.File;
import java.util.List;
import javax.annotation.Nullable;
import org.pqca.indexing.IBuildType;
import org.pqca.indexing.IndexingService;
import org.pqca.progress.IProgressDispatcher;

public final class JavaIndexService extends IndexingService {

    public JavaIndexService(@Nonnull File baseDirectory) {
        this(null, baseDirectory);
    }

    public JavaIndexService(
            @Nullable IProgressDispatcher progressDispatcher, @Nonnull File baseDirectory) {
        super(progressDispatcher, baseDirectory, "java", ".java");
        this.setExcludePatterns(null);
    }

    @Override
    public void setExcludePatterns(@Nullable List<String> patterns) {
        if (patterns == null) {
            super.setExcludePatterns(
                    List.of(
                            "src/test/",
                            "/package-info\\.java$",
                            "/module-info\\.java$",
                            "Test\\.java$"));
        } else {
            super.setExcludePatterns(patterns);
        }
    }

    @Override
    public boolean isModule(@Nonnull File directory) {
        if (!directory.isDirectory()) {
            return false;
        }

        // A Maven or Gradle project needs a source directory to qualify as a module.
        final File srcFolder = new File(directory, "src");
        if (!srcFolder.exists()) {
            return false;
        }
        final File pomFile = new File(directory, "pom.xml");
        return (pomFile.exists() && pomFile.isFile()) || hasGradleBuildFile(directory);
    }

    /**
     * Gradle lets a project name its build file freely ({@code buildFileName} in {@code
     * settings.gradle}). Spring's projects call it {@code <module>.gradle}, e.g. {@code
     * crypto/spring-security-crypto.gradle}, so any {@code *.gradle} or {@code *.gradle.kts} counts
     * except the settings and init scripts.
     */
    private static boolean hasGradleBuildFile(@Nonnull File directory) {
        final File[] files = directory.listFiles();
        if (files == null) {
            return false;
        }
        for (File file : files) {
            final String name = file.getName();
            if (file.isFile()
                    && (name.endsWith(".gradle") || name.endsWith(".gradle.kts"))
                    && !name.startsWith("settings.")
                    && !name.startsWith("init.")) {
                return true;
            }
        }
        return false;
    }

    @Override
    @Nullable public IBuildType getMainBuildTypeFromModuleDirectory(@Nonnull File directory) {
        if (!directory.isDirectory()) {
            return null;
        }

        // Prefer Maven if both build files are present.
        final File pomFile = new File(directory, "pom.xml");
        if (pomFile.exists() && pomFile.isFile()) {
            return JavaBuildType.MAVEN;
        }

        // Check the Groovy and Kotlin Gradle build files, whatever their name.
        if (hasGradleBuildFile(directory)) {
            return JavaBuildType.GRADLE;
        }
        return null;
    }
}
