/*
 * Copyright 2026-2026 the original author or authors.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package org.springaicommunity.mcp.security.conformance.legacy.client.condition;

import java.lang.annotation.Documented;
import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

import org.springframework.context.annotation.Conditional;

/**
 * Condition to include beans only when certain scenarios are active / inactive. Checks
 * the value of the {@code MCP_CONFORMANCE_SCENARIO} environment variable and matches
 * against {@link #included()} and {@link #excluded()}. Exactly one of these attributes
 * must be defined.
 * <p>
 * Usage: <pre>
 *
 * &#64;Configuration
 * &#64;ConditionalOnScenario(excluded =
 *   {
 *     "auth/pre-registration",
 *     "auth/client-credentials-basic"
 *   }
 * )
 * public class DefaultConfiguration {
 *     // ...
 * }
 * </pre>
 *
 * @author Daniel Garnier-Moiroux
 * @see OnScenarioCondition
 */
@Target({ ElementType.TYPE, ElementType.METHOD })
@Retention(RetentionPolicy.RUNTIME)
@Documented
@Conditional(OnScenarioCondition.class)
public @interface ConditionalOnScenario {

	String[] included() default {};

	String[] excluded() default {};

}
