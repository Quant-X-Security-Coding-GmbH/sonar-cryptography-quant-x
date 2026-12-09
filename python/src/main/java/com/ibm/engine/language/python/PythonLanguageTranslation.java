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
package com.ibm.engine.language.python;

import com.ibm.engine.detection.IType;
import com.ibm.engine.detection.MatchContext;
import com.ibm.engine.language.ILanguageTranslation;
import java.util.Collections;
import java.util.List;
import java.util.Optional;
import javax.annotation.Nonnull;
import javax.annotation.Nullable;
import org.sonar.plugins.python.api.symbols.Symbol;
import org.sonar.plugins.python.api.symbols.Usage;
import org.sonar.plugins.python.api.tree.Argument;
import org.sonar.plugins.python.api.tree.AssignmentStatement;
import org.sonar.plugins.python.api.tree.CallExpression;
import org.sonar.plugins.python.api.tree.Expression;
import org.sonar.plugins.python.api.tree.ExpressionList;
import org.sonar.plugins.python.api.tree.Name;
import org.sonar.plugins.python.api.tree.QualifiedExpression;
import org.sonar.plugins.python.api.tree.RegularArgument;
import org.sonar.plugins.python.api.tree.Tree;

public class PythonLanguageTranslation implements ILanguageTranslation<Tree> {

    @Nonnull
    @Override
    public Optional<String> getMethodName(
            @Nonnull MatchContext matchContext, @Nonnull Tree methodInvocation) {
        if (methodInvocation instanceof CallExpression callExpression) {
            // We use "name" and not "fullyQualifiedName" to make it like in the Java implementation
            Symbol methodInvocationSymbol = callExpression.calleeSymbol();
            if (methodInvocationSymbol != null) {
                return Optional.of(methodInvocationSymbol.name());
            } else if (callExpression.callee()
                    instanceof Name nameTree) { // Rare case when the symbol is not defined,
                // sometimes for imported classes
                return Optional.of(nameTree.name());
            }
        }
        return Optional.empty();
    }

    @Nonnull
    @Override
    public Optional<IType> getInvokedObjectTypeString(
            @Nonnull MatchContext matchContext, @Nonnull Tree methodInvocation) {
        // This method should return the type of the *invoked object* (or qualifier): for a method
        // invocation `X25519PrivateKey.generate()`, it should return
        // `cryptography.hazmat.primitives.asymmetric.X25519PrivateKey`, and for
        // `global_var.bit_count()`, it should return the type of `global_var`.
        if (methodInvocation instanceof CallExpression callExpression) {
            // We will call `resolveTreeType`, that will return an IType accepting the function name
            // "type" (like `cryptography.hazmat.primitives.asymmetric.dsa.DSAPublicNumbers`) as
            // well as the "invoked object type" (`cryptography.hazmat.primitives.asymmetric.dsa`)
            // used in the rule's `forObjectTypes`
            if (callExpression.callee() instanceof QualifiedExpression qualifiedExpression) {
                return PythonSemantic.resolveTreeType(qualifiedExpression.name())
                        .map(type ->
                                requireResolvedOwner(
                                        type,
                                        qualifiedExpression.name(),
                                        qualifiedExpression.qualifier()));
            } else if (callExpression.callee() instanceof Name functionName) {
                return PythonSemantic.resolveTreeType(functionName)
                        .map(type -> requireResolvedOwner(type, functionName, null));
            }
        }
        return Optional.empty();
    }

    /**
     * Packages whose rules match generic method names ({@code new}, {@code generate}, {@code
     * split}, ...). When the type of a call's receiver cannot be resolved, {@link
     * PythonSemantic#resolveTreeType} accepts every type, so for these packages the method name
     * alone would decide, and {@code anything.new(...)} or {@code text.split(":")} would be
     * reported. An owner type in one of these packages therefore only matches when the callee's
     * fully qualified name really resolves into it.
     */
    private static final List<String> PACKAGES_REQUIRING_RESOLVED_OWNER =
            List.of("Crypto.", "Cryptodome.");

    /**
     * Packages whose rules also have to match calls on receivers of unknown type (a pyca key
     * returned from elsewhere, {@code private_key.sign(...)}), so an unresolved receiver keeps
     * matching. A receiver that evidently is something else, though, does not: see {@link
     * #receiverBelongsToOtherOwner}.
     */
    private static final List<String> PACKAGES_REJECTING_OTHER_OWNERS = List.of("cryptography.");

    /**
     * Whether the receiver of a call evidently is not the rule's owner type, although its type is
     * unresolved:
     *
     * <ul>
     *   <li>it is written as a reference to another class, {@code mlkem.MLKEM768PrivateKey} in
     *       {@code mlkem.MLKEM768PrivateKey.generate()} for the owner {@code X25519PrivateKey};
     *   <li>it is a variable that is only ever assigned objects constructed by calls outside the
     *       owner's package, {@code pkey = crypto.PKey()} before pyOpenSSL's {@code
     *       pkey.generate_key(...)} for the owner {@code Fernet}.
     * </ul>
     */
    private static boolean receiverBelongsToOtherOwner(
            @Nullable Expression receiver, @Nonnull String ownerType) {
        final String ownerName = ownerType.substring(ownerType.lastIndexOf('.') + 1);
        if (receiver instanceof QualifiedExpression qualifiedReceiver) {
            final String receiverName = qualifiedReceiver.name().name();
            return isClassName(ownerName)
                    && isClassName(receiverName)
                    && !receiverName.equals(ownerName);
        }
        if (receiver instanceof Name name && name.symbol() != null) {
            final String ownerPackage = ownerType.substring(0, ownerType.indexOf('.') + 1);
            final List<Usage> bindings =
                    name.symbol().usages().stream().filter(Usage::isBindingUsage).toList();
            return !bindings.isEmpty()
                    && bindings.stream()
                            .allMatch(binding -> constructedOutside(binding.tree(), ownerPackage));
        }
        return false;
    }

    private static boolean isClassName(@Nonnull String name) {
        return !name.isEmpty() && Character.isUpperCase(name.charAt(0));
    }

    /** Whether the binding is {@code name = call(...)} with a call resolved outside the package. */
    private static boolean constructedOutside(@Nonnull Tree binding, @Nonnull String ownerPackage) {
        if (!(binding.parent() instanceof ExpressionList targets)
                || targets.expressions().size() != 1
                || !(targets.parent() instanceof AssignmentStatement assignment)
                || assignment.lhsExpressions().size() != 1
                || !(assignment.assignedValue() instanceof CallExpression call)) {
            return false;
        }
        final Symbol callee = call.calleeSymbol();
        final String calleeName = callee == null ? null : callee.fullyQualifiedName();
        return calleeName != null && !calleeName.startsWith(ownerPackage);
    }

    @Nonnull
    private static IType requireResolvedOwner(
            @Nonnull IType type, @Nonnull Name callee, @Nullable Expression receiver) {
        final String calleeFullyQualifiedName =
                Optional.ofNullable(callee.symbol()).map(Symbol::fullyQualifiedName).orElse(null);
        return (String ownerType) -> {
            if (PACKAGES_REJECTING_OTHER_OWNERS.stream().anyMatch(ownerType::startsWith)
                    && receiverBelongsToOtherOwner(receiver, ownerType)) {
                return false;
            }
            if (PACKAGES_REQUIRING_RESOLVED_OWNER.stream().noneMatch(ownerType::startsWith)) {
                return type.is(ownerType);
            }
            return calleeFullyQualifiedName != null
                    && calleeFullyQualifiedName.startsWith(ownerType + ".")
                    && type.is(ownerType);
        };
    }

    @Override
    public @Nonnull Optional<IType> getMethodReturnTypeString(
            @Nonnull MatchContext matchContext, @Nonnull Tree methodInvocation) {
        // TODO: This does not take the subscriptionIndex into account, so it will return an IType
        // accepting the type of all
        return PythonSemantic.resolveTreeType(methodInvocation);
    }

    @Override
    public @Nonnull List<IType> getMethodParameterTypes(
            @Nonnull MatchContext matchContext, @Nonnull Tree methodInvocation) {
        if (methodInvocation instanceof CallExpression callExpression) {
            List<Argument> arguments = callExpression.arguments();
            if (!arguments.isEmpty()) {
                // Count ALL argument types including *args and **kwargs to prevent false matches
                // when rules specify .withoutParameters()
                return arguments.stream()
                        .<Optional<IType>>map(argument -> {
                            if (argument instanceof RegularArgument regularArg) {
                                return PythonSemantic.resolveTreeType(regularArg.expression());
                            } else {
                                // For non-regular arguments (*args, **kwargs), return a
                                // placeholder type
                                // that will never match any specific type in detection
                                // rules.
                                // This ensures they are counted as parameters without
                                // matching wildcards.
                                return Optional.<IType>of(
                                        new IType() {
                                            @Override
                                            public boolean is(@Nonnull String type) {
                                                // Use unique markers that won't conflict
                                                // with actual types or wildcards
                                                return type.equals("__PYTHON_VARARGS__")
                                                        || type.equals("__PYTHON_KWARGS__");
                                            }
                                        });
                            }
                        })
                        .filter(Optional::isPresent)
                        .map(Optional::get)
                        .toList();
            }
        }
        return Collections.emptyList();
    }

    @Override
    public @Nonnull Optional<String> resolveIdentifierAsString(
            @Nonnull MatchContext matchContext, @Nonnull Tree name) {
        if (name instanceof Name nameTree) {
            return Optional.of(nameTree.name());
        }
        return Optional.empty();
    }

    @Override
    public @Nonnull Optional<String> getEnumIdentifierName(
            @Nonnull MatchContext matchContext, @Nonnull Tree enumIdentifier) {
        // TODO: Implement enums in the Python case?
        return Optional.empty();
    }

    @Override
    public @Nonnull Optional<String> getEnumClassName(
            @Nonnull MatchContext matchContext, @Nonnull Tree enumClass) {
        // TODO: Implement enums in the Python case?
        return Optional.empty();
    }
}
