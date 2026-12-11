package example;

import cj.geochat.ability.swagger.annotation.EnableCjSwagger;
import cj.geochat.ability.swagger.config.DefaultSwagger3Config;
import io.swagger.v3.oas.models.OpenAPI;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.springframework.context.annotation.AnnotationConfigApplicationContext;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.env.MapPropertySource;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class PackagedSwaggerTest {
    @Test
    void startsWithoutAppdocProperties() {
        assertTrue(DefaultSwagger3Config.class.getProtectionDomain().getCodeSource()
                .getLocation().getPath().endsWith("cj-geochat-ability-swagger-1.5.2.jar"));
        try (var context = context(Map.of())) {
            var api = context.getBean(OpenAPI.class);
            assertEquals("GeoChat API", api.getInfo().getTitle());
            assertEquals("unspecified", api.getInfo().getVersion());
        }
    }

    @Test
    void partialAndBlankMetadataGetOnlyMissingDefaults() {
        try (var context = context(Map.of(
                "appdoc.info.title", "   ", "appdoc.info.description", "Hello",
                "appdoc.external-docs.url", "https://example.invalid/guide"))) {
            var api = context.getBean(OpenAPI.class);
            assertEquals("GeoChat API", api.getInfo().getTitle());
            assertEquals("unspecified", api.getInfo().getVersion());
            assertEquals("Hello", api.getInfo().getDescription());
            assertEquals("https://example.invalid/guide", api.getExternalDocs().getUrl());
        }
    }

    @Test
    void explicitTitleVersionContactAndLicenseArePreserved() {
        try (var context = context(Map.of(
                "appdoc.info.title", "Local consumer API", "appdoc.info.version", "2026.12",
                "appdoc.info.contact.name", "Example team", "appdoc.info.license.name", "Apache-2.0"))) {
            var api = context.getBean(OpenAPI.class);
            assertNotNull(api.getInfo());
            assertEquals("Local consumer API", api.getInfo().getTitle());
            assertEquals("2026.12", api.getInfo().getVersion());
            assertEquals("Example team", api.getInfo().getContact().getName());
            assertEquals("Apache-2.0", api.getInfo().getLicense().getName());
        }
    }

    private static AnnotationConfigApplicationContext context(Map<String, Object> properties) {
        var context = new AnnotationConfigApplicationContext();
        context.getEnvironment().getPropertySources().addFirst(new MapPropertySource("fixture", properties));
        context.register(App.class);
        try {
            context.refresh();
            return context;
        } catch (RuntimeException failure) {
            context.close();
            throw failure;
        }
    }

    @Configuration(proxyBeanMethods = false)
    @EnableCjSwagger
    static class App {}
}
