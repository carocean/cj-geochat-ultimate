package example;

import cj.geochat.ability.websocket.annotation.EnableCjWebsocket;
import cj.geochat.ability.websocket.config.DefaultWebSocketConfig;
import jakarta.websocket.OnMessage;
import jakarta.websocket.server.ServerContainer;
import jakarta.websocket.server.ServerEndpoint;
import java.lang.reflect.Proxy;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import org.junit.jupiter.api.Test;
import org.springframework.context.annotation.AnnotationConfigApplicationContext;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.mock.web.MockServletContext;
import org.springframework.web.context.support.AnnotationConfigWebApplicationContext;
import org.springframework.web.socket.server.standard.ServerEndpointExporter;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class PackagedWebSocketTest {
    @Test
    void workerDoesNotRequireAWebSocketContainer() {
        assertTrue(DefaultWebSocketConfig.class.getProtectionDomain().getCodeSource()
                .getLocation().getPath().endsWith("cj-geochat-ability-websocket-1.5.2.jar"));
        try (var context = new AnnotationConfigApplicationContext(DefaultApp.class)) {
            assertTrue(context.getBeansOfType(ServerEndpointExporter.class).isEmpty());
        }
    }

    @Test
    void servletApplicationRegistersEndpointWithDefaultExporter() {
        servlet(DefaultApp.class, "serverEndpointExporter");
    }

    @Test
    void servletApplicationKeepsCustomExporterWithoutDuplicates() {
        servlet(CustomApp.class, "applicationExporter");
    }

    private static void servlet(Class<?> application, String exporter) {
        var registrations = new ArrayList<Object>();
        var container = (ServerContainer) Proxy.newProxyInstance(
                ServerContainer.class.getClassLoader(), new Class<?>[] { ServerContainer.class },
                (proxy, method, args) -> {
                    if (method.getName().equals("addEndpoint")) {
                        registrations.add(args[0]);
                        return null;
                    }
                    throw new UnsupportedOperationException(method.getName());
                });
        var servlet = new MockServletContext();
        servlet.setAttribute(ServerContainer.class.getName(), container);
        try (var context = new AnnotationConfigWebApplicationContext()) {
            context.setServletContext(servlet);
            context.register(application);
            context.refresh();
            assertEquals(Set.of(exporter), context.getBeansOfType(ServerEndpointExporter.class).keySet());
            assertEquals(List.of(Echo.class), registrations);
        }
    }

    @ServerEndpoint("/fixture/echo")
    public static class Echo {
        @OnMessage
        public String echo(String message) {
            return message;
        }
    }

    @Configuration
    @EnableCjWebsocket
    static class DefaultApp {
        @Bean
        Echo endpoint() {
            return new Echo();
        }
    }

    @Configuration
    @EnableCjWebsocket
    static class CustomApp {
        @Bean
        Echo endpoint() {
            return new Echo();
        }

        @Bean
        ServerEndpointExporter applicationExporter() {
            return new ServerEndpointExporter();
        }
    }
}
