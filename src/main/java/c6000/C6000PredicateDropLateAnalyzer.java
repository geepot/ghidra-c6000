/* ###
 * Copyright 2026 ghidra-c6000 contributors
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package c6000;

import ghidra.app.services.AnalysisPriority;

/**
 * Predicate drops again once C6000 Prototypes has set the callees' prototypes. Before that a call reads
 * every argument register, so a predicated write of an argument register whose other path only passes
 * the old value to a callee that does not take it stays predicated. This pass only adds drops: predicate
 * regions and implied guards have taken the earlier ones as given.
 */
public final class C6000PredicateDropLateAnalyzer extends C6000PredicateDropAnalyzer {
	/** Behind C6000 Prototypes (Integer.MAX_VALUE / 2 + 16). */
	private static final AnalysisPriority AFTER_PROTOTYPES = new AnalysisPriority("C6000 late predicate drops", Integer.MAX_VALUE / 2 + 24);

	public C6000PredicateDropLateAnalyzer() {
		super("C6000 Predicate Drops After Prototypes",
			"Drops the predicates that only the callees' prototypes show may go, once C6000 Prototypes has set them",
			AFTER_PROTOTYPES, true);
	}
}
