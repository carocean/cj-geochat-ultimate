package example;

import cj.geochat.ability.swagger.annotation.EnableCjSwagger;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.swagger.v3.oas.models.OpenAPI;
import java.util.HashMap;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.springdoc.core.configuration.SpringDocConfiguration;
import org.springdoc.core.properties.SpringDocConfigProperties;
import org.springdoc.webmvc.core.configuration.MultipleOpenApiSupportConfiguration;
import org.springdoc.webmvc.core.configuration.SpringDocWebMvcConfiguration;
import org.springframework.boot.autoconfigure.ImportAutoConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.env.MapPropertySource;
import org.springframework.mock.web.MockServletContext;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.context.support.AnnotationConfigWebApplicationContext;
import org.springframework.web.servlet.config.annotation.EnableWebMvc;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;

class PackagedGroupedSwaggerTest {
    @Test
    void standardBearerMetadataCanOmitIn() throws Exception {
        var output = grouped(Map.of(
                "appdoc.token.name", "exampleBearer",
                "appdoc.token.type", "http",
                "appdoc.token.scheme", "bearer"));
        var doc = output.document();
        var scheme = doc.at("/components/securitySchemes/exampleBearer");
        assertEquals("http", scheme.path("type").asText());
        assertEquals("bearer", scheme.path("scheme").asText());
        assertFalse(scheme.has("in"));
        assertNull(output.source().getComponents().getParameters());
        assertTrue(doc.at("/security/0/exampleBearer").isArray());
        assertTrue(doc.at("/paths/~1fixture~1visible/get/security/0/exampleBearer").isArray());
    }

    @Test
    void explicitApiKeyPlacementAndExistingGroupRequirementsRemain() throws Exception {
        var output = grouped(Map.of(
                "appdoc.token.name", "X-Documentation-Example",
                "appdoc.token.type", "apiKey",
                "appdoc.token.in", "header"));
        var doc = output.document();
        var scheme = doc.at("/components/securitySchemes/X-Documentation-Example");
        assertEquals("apiKey", scheme.path("type").asText());
        assertEquals("header", scheme.path("in").asText());
        assertEquals("header", output.source().getComponents().getParameters()
                .get("X-Documentation-Example").getIn());
        assertTrue(doc.at("/paths/~1fixture~1visible/get/security/0/X-Documentation-Example").isArray());
    }

    @Test
    void tokenlessDocsNeedNoSecurityMetadata() throws Exception {
        var doc = grouped(Map.of()).document();
        assertTrue(doc.at("/components/securitySchemes").isMissingNode());
        assertTrue(doc.at("/paths/~1fixture~1visible/get/security").isMissingNode());
    }

    @Test
    void apiKeyWithoutRequiredPlacementGetsAConfigurationDiagnostic() {
        Throwable cause = assertThrows(RuntimeException.class, () -> grouped(Map.of(
                "appdoc.token.name", "X-Documentation-Example",
                "appdoc.token.type", "apiKey")));
        while (cause.getCause() != null) {
            cause = cause.getCause();
        }
        assertEquals("appdoc.token.in is required for an API key", cause.getMessage());
    }

    private record GroupOutput(JsonNode document, OpenAPI source) {}

    private static GroupOutput grouped(Map<String, Object> token) throws Exception {
        var properties = new HashMap<>(token);
        properties.put("springdoc.group-configs[0].group", "fixture-docs");
        properties.put("springdoc.group-configs[0].paths-to-match[0]", "/fixture/visible");
        try (var context = new AnnotationConfigWebApplicationContext()) {
            context.setServletContext(new MockServletContext());
            context.getEnvironment().getPropertySources().addFirst(new MapPropertySource("fixture", properties));
            context.register(App.class);
            context.refresh();
            var response = MockMvcBuilders.webAppContextSetup(context).build()
                    .perform(get("/v3/api-docs/fixture-docs")).andReturn().getResponse();
            assertEquals(200, response.getStatus(), response.getContentAsString());
            var doc = new ObjectMapper().readTree(response.getContentAsByteArray());
            assertTrue(doc.at("/paths/~1fixture~1visible/get").isObject(), doc.toString());
            assertTrue(doc.at("/paths/~1fixture~1excluded").isMissingNode(), doc.toString());
            return new GroupOutput(doc, context.getBean(OpenAPI.class));
        }
    }

    @Configuration(proxyBeanMethods = false)
    @EnableWebMvc
    @EnableCjSwagger
    @ImportAutoConfiguration({SpringDocConfiguration.class, SpringDocConfigProperties.class,
            SpringDocWebMvcConfiguration.class, MultipleOpenApiSupportConfiguration.class})
    static class App {
        @Bean FixtureController fixtureController() { return new FixtureController(); }
    }

    @RestController
    static class FixtureController {
        @GetMapping("/fixture/visible") String visible() { return "fixture"; }
        @GetMapping("/fixture/excluded") String excluded() { return "excluded"; }
    }
}
