/*
 * Sonar Cryptography Plugin
 * Copyright (C) 2025 PQCA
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
package org.pqca.indexing.python;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.pqca.errors.ClientDisconnected;
import org.pqca.indexing.ProjectModule;
import org.sonar.api.batch.fs.InputFile;

class PythonIndexServiceTest {
    @Test
    void testDefaultExclusion() throws ClientDisconnected {
        final PythonIndexService pythonIndexService = new PythonIndexService(new File("."));
        final List<ProjectModule> projectModules = pythonIndexService.index(null);
        assertThat(projectModules).hasSize(0);
    }

    @Test
    void testNoExclusion() throws ClientDisconnected {
        final PythonIndexService pythonIndexService = new PythonIndexService(new File("."));
        pythonIndexService.setExcludePatterns(List.of());
        final List<ProjectModule> projectModules = pythonIndexService.index(null);
        assertThat(projectModules).hasSize(1);
        final ProjectModule projectModule = projectModules.getFirst();
        assertThat(projectModule.inputFileList()).hasSize(1);
    }

    @Test
    void testDefaultExclusionOfTestFiles(@TempDir Path project)
            throws ClientDisconnected, IOException {
        final List<String> kept =
                List.of(
                        "pkg/crypto_util.py",
                        "pkg/latest.py",
                        "pkg/contest_util.py",
                        "pkg/attest/digest.py",
                        "pkg/SelfTest/__init__.py");
        final List<String> excluded =
                List.of(
                        "pkg/test_crypto.py",
                        "pkg/crypto_test.py",
                        "pkg/test.py",
                        "pkg/SelfTest/Cipher/test_CTR.py",
                        "tests/helpers.py",
                        "test/helpers.py",
                        "src/test/helpers.py");
        Files.writeString(project.resolve("pyproject.toml"), "[project]\nname = \"demo\"\n");
        for (String file : Stream.concat(kept.stream(), excluded.stream()).toList()) {
            final Path path = project.resolve(file);
            Files.createDirectories(path.getParent());
            Files.writeString(path, "from Crypto.Hash import SHA256\n\nSHA256.new(b\"data\")\n");
        }

        final List<ProjectModule> projectModules =
                new PythonIndexService(project.toFile()).index(null);
        assertThat(projectModules).hasSize(1);
        assertThat(projectModules.getFirst().inputFileList())
                .map(InputFile::relativePath)
                .containsExactlyInAnyOrderElementsOf(kept);
    }
}
