package cj.geochat.ability.feign;

import cj.geochat.ability.feign.config.DefaultFeignConfiguration;
import com.google.gson.Gson;
import com.sun.net.httpserver.HttpServer;
import feign.Feign;
import org.junit.jupiter.api.Test;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestMethod;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;

import static org.junit.jupiter.api.Assertions.assertEquals;

class ComposedFeignMappingTest {

    public interface ReadSide {
        @GetMapping("/composed-get")
        Reply get();
    }

    public interface WriteSide {
        @PostMapping("/composed-post")
        Reply post();

        @RequestMapping(value = "/legacy", method = RequestMethod.GET)
        Reply legacy();
    }

    public interface MultiApi extends ReadSide, WriteSide {
        default String localDefault() {
            return "local";
        }
    }

    public static class Reply {
        String marker;
    }

    @Test
    void bindsBothInheritedComposedMappingsWithoutChangingLegacyEnvelopeDecoding() throws Exception {
        var address = new InetSocketAddress(InetAddress.getByName("127.0.0.1"), 0);
        var server = HttpServer.create(address, 0);
        server.createContext("/composed-get", exchange -> respond(exchange,
                "GET", "{\"marker\":\"get\"}"));
        server.createContext("/composed-post", exchange -> respond(exchange,
                "POST", "{\"marker\":\"post\"}"));
        server.createContext("/legacy", exchange -> respond(exchange,
                "GET", "{\"code\":\"2000\",\"data\":{\"marker\":\"legacy\"}}"));
        server.start();
        try {
            var decoder = new ResultDecoder((response, type) -> {
                try (var reader = response.body().asReader(StandardCharsets.UTF_8)) {
                    if (type == String.class) {
                        var text = new StringBuilder();
                        char[] buffer = new char[256];
                        int count;
                        while ((count = reader.read(buffer)) != -1) text.append(buffer, 0, count);
                        return text.toString();
                    }
                    return new Gson().fromJson(reader, type);
                }
            });
            var client = Feign.builder().contract(new DefaultFeignConfiguration().feignContract())
                    .decoder(decoder)
                    .target(MultiApi.class, "http://127.0.0.1:" + server.getAddress().getPort());
            assertEquals("legacy", client.legacy().marker);
            assertEquals("get", client.get().marker);
            assertEquals("post", client.post().marker);
            assertEquals("local", client.localDefault());
        } finally {
            server.stop(0);
        }
    }

    private static void respond(com.sun.net.httpserver.HttpExchange exchange, String verb, String text)
            throws java.io.IOException {
        var bytes = text.getBytes(StandardCharsets.UTF_8);
        try {
            exchange.sendResponseHeaders(verb.equals(exchange.getRequestMethod()) ? 200 : 405, bytes.length);
            exchange.getResponseBody().write(bytes);
        } finally {
            exchange.close();
        }
    }
}
