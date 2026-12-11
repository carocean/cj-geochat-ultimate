package cj.geochat.ability.websocket.annotation;

import cj.geochat.ability.websocket.config.DefaultWebSocketConfig;
import org.springframework.context.annotation.DeferredImportSelector;
import org.springframework.context.annotation.Import;
import org.springframework.core.type.AnnotationMetadata;

import java.lang.annotation.Documented;
import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

@Retention(RetentionPolicy.RUNTIME)
@Target(ElementType.TYPE)
@Documented
@Import(EnableCjWebsocket.ServletExporterImport.class)
public @interface EnableCjWebsocket {
    /** Let application bean definitions be processed before the fallback exporter. */
    final class ServletExporterImport implements DeferredImportSelector {
        @Override
        public String[] selectImports(AnnotationMetadata metadata) {
            return new String[]{DefaultWebSocketConfig.class.getName()};
        }
    }
}
