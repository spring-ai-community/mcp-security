package org.springaicommunity.mcp.security.server.config;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

import org.springframework.security.config.ObjectPostProcessor;

/**
 * Records the classes of the objects that go through its post-processor.
 */
class PostProcessorRecorder {

	private final List<Class<?>> postProcessedClasses = new ArrayList<>();

	ObjectPostProcessor<Object> getPostProcessor() {
		return new ObjectPostProcessor<>() {
			@Override
			public <O> O postProcess(O object) {
				postProcessedClasses.add(object.getClass());
				return object;
			}
		};
	}

	List<Class<?>> getPostProcessedClasses() {
		return Collections.unmodifiableList(this.postProcessedClasses);
	}

}
