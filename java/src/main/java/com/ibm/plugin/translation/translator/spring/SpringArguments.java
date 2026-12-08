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
package com.ibm.plugin.translation.translator.spring;

import java.util.List;
import java.util.Optional;
import javax.annotation.Nonnull;
import org.sonar.plugins.java.api.tree.ExpressionTree;
import org.sonar.plugins.java.api.tree.IdentifierTree;
import org.sonar.plugins.java.api.tree.MemberSelectExpressionTree;
import org.sonar.plugins.java.api.tree.MethodInvocationTree;
import org.sonar.plugins.java.api.tree.NewClassTree;
import org.sonar.plugins.java.api.tree.Tree;

/**
 * The arguments of the constructor or method call a Spring finding was made on. Values are read
 * only when the compiler could fold them to a constant (a literal, a constant expression, a {@code
 * static final} field) or when they name an enum constant; anything else counts as unknown, and the
 * translation then leaves the parameter out rather than guessing it.
 */
final class SpringArguments {

    @Nonnull private final List<ExpressionTree> arguments;

    private SpringArguments(@Nonnull List<ExpressionTree> arguments) {
        this.arguments = arguments;
    }

    @Nonnull
    static SpringArguments of(@Nonnull Tree call) {
        if (call instanceof NewClassTree newClassTree) {
            return new SpringArguments(List.copyOf(newClassTree.arguments()));
        } else if (call instanceof MethodInvocationTree methodInvocationTree) {
            return new SpringArguments(List.copyOf(methodInvocationTree.arguments()));
        }
        return new SpringArguments(List.of());
    }

    int size() {
        return arguments.size();
    }

    /** Whether the argument at {@code index} exists and has the given type. */
    boolean isType(int index, @Nonnull String type) {
        return index < arguments.size() && arguments.get(index).symbolType().is(type);
    }

    /** The index of the first argument of the given type, or -1. */
    int indexOfType(@Nonnull String type) {
        for (int i = 0; i < arguments.size(); i++) {
            if (arguments.get(i).symbolType().is(type)) {
                return i;
            }
        }
        return -1;
    }

    @Nonnull
    Optional<Integer> integer(int index) {
        return constant(index).filter(Integer.class::isInstance).map(Integer.class::cast);
    }

    @Nonnull
    Optional<String> string(int index) {
        return constant(index).filter(String.class::isInstance).map(String.class::cast);
    }

    @Nonnull
    Optional<Boolean> bool(int index) {
        return constant(index).filter(Boolean.class::isInstance).map(Boolean.class::cast);
    }

    /**
     * The name of the enum constant passed at {@code index} ({@code RsaAlgorithm.OAEP} or a
     * statically imported {@code OAEP}), if the argument is one of {@code enumType}.
     */
    @Nonnull
    Optional<String> enumConstant(int index, @Nonnull String enumType) {
        if (!isType(index, enumType)) {
            return Optional.empty();
        }
        final ExpressionTree argument = arguments.get(index);
        if (argument instanceof MemberSelectExpressionTree memberSelect) {
            return Optional.of(memberSelect.identifier().name());
        } else if (argument instanceof IdentifierTree identifier
                // a static import of the constant, not a variable that holds one
                && identifier.symbol().owner() != null
                && identifier.symbol().owner().type().is(enumType)) {
            return Optional.of(identifier.name());
        }
        return Optional.empty();
    }

    @Nonnull
    private Optional<Object> constant(int index) {
        if (index < 0 || index >= arguments.size()) {
            return Optional.empty();
        }
        return arguments.get(index).asConstant();
    }
}
