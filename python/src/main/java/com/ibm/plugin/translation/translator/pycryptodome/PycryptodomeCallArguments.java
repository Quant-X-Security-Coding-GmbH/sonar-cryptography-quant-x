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
package com.ibm.plugin.translation.translator.pycryptodome;

import com.ibm.engine.detection.ResolvedValue;
import com.ibm.engine.language.python.PythonSemantic;
import java.util.List;
import java.util.Optional;
import javax.annotation.Nonnull;
import org.sonar.plugins.python.api.tree.Argument;
import org.sonar.plugins.python.api.tree.CallExpression;
import org.sonar.plugins.python.api.tree.Expression;
import org.sonar.plugins.python.api.tree.RegularArgument;
import org.sonar.plugins.python.api.tree.Tree;

/**
 * Reads arguments of the call a PyCryptodome finding was made on. The detection rules capture
 * algorithm parameters themselves; this helper answers what a node-by-node translation cannot see:
 * whether an optional parameter was passed at all (to apply the library default only when it was
 * not), and parameters that select the algorithm itself ({@code truncate}, {@code curve}, the
 * bcrypt {@code cost}).
 */
final class PycryptodomeCallArguments {

    private PycryptodomeCallArguments() {
        // utility
    }

    /**
     * Whether the call passes the parameter, by keyword or at its positional index. A call that
     * unpacks {@code *args} or {@code **kwargs} may pass it, so it counts as passing it: the
     * library default is then not assumed.
     */
    static boolean has(@Nonnull Tree call, @Nonnull String keyword, int position) {
        if (call instanceof CallExpression callExpression
                && callExpression.arguments().stream()
                        .anyMatch(argument -> !(argument instanceof RegularArgument))) {
            return true;
        }
        return argument(call, keyword, position).isPresent();
    }

    /** The parameter's value resolved to a string, e.g. a literal or a variable assigned one. */
    @Nonnull
    static Optional<String> string(@Nonnull Tree call, @Nonnull String keyword, int position) {
        return argument(call, keyword, position)
                .flatMap(expression -> {
                    final List<ResolvedValue<String, Tree>> values =
                            PythonSemantic.resolveValues(
                                    String.class, expression, List.of(), null, false, null);
                    return values.stream().map(ResolvedValue::value).findFirst();
                });
    }

    /** The parameter's value resolved to an integer, e.g. a literal or a variable assigned one. */
    @Nonnull
    static Optional<Integer> integer(@Nonnull Tree call, @Nonnull String keyword, int position) {
        return argument(call, keyword, position)
                .flatMap(expression -> {
                    final List<ResolvedValue<Integer, Tree>> values =
                            PythonSemantic.resolveValues(
                                    Integer.class, expression, List.of(), null, false, null);
                    return values.stream().map(ResolvedValue::value).findFirst();
                });
    }

    @Nonnull
    private static Optional<Expression> argument(
            @Nonnull Tree call, @Nonnull String keyword, int position) {
        if (!(call instanceof CallExpression callExpression)) {
            return Optional.empty();
        }
        final List<Argument> arguments = callExpression.arguments();
        for (int i = 0; i < arguments.size(); i++) {
            if (!(arguments.get(i) instanceof RegularArgument regularArgument)) {
                // *args or **kwargs: the parameter cannot be located statically
                return Optional.empty();
            }
            if (regularArgument.keywordArgument() != null) {
                if (regularArgument.keywordArgument().name().equals(keyword)) {
                    return Optional.of(regularArgument.expression());
                }
            } else if (i == position) {
                return Optional.of(regularArgument.expression());
            }
        }
        return Optional.empty();
    }
}
