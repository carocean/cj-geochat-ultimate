package example;

import cj.geochat.ability.api.ApiResultHandler;
import cj.geochat.ability.api.R;
import cj.geochat.ability.api.ResultCode;
import cj.geochat.ability.api.annotation.ApiResult;
import cj.geochat.ability.api.annotation.EnableCjApi;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.io.ByteArrayResource;
import org.springframework.core.io.Resource;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.mock.web.MockServletContext;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.context.support.AnnotationConfigWebApplicationContext;
import org.springframework.web.servlet.config.annotation.EnableWebMvc;

import java.nio.charset.StandardCharsets;
import java.util.Collections;

import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;

public class ApiConsumerTest {
    private AnnotationConfigWebApplicationContext context;
    private MockMvc client;

    @BeforeEach
    void start() {
        context = new AnnotationConfigWebApplicationContext();
        context.setServletContext(new MockServletContext());
        context.register(Config.class);
        context.refresh();
        client = MockMvcBuilders.webAppContextSetup(context).build();
    }

    @AfterEach
    void stop() {
        if (context != null) context.close();
    }

    @Test
    void adviceRunsFromTheInstalledAbilityJar() {
        String source = ApiResultHandler.class.getProtectionDomain()
                .getCodeSource().getLocation().getPath();
        assertTrue(source.endsWith("/cj-geochat-ability-api-1.5.2.jar"), source);
    }

    @Test
    void stringEntityRetainsStatusHeadersAndWrapsUnicodeOnce() throws Exception {
        MvcResult result = client.perform(get("/entity")).andReturn();
        assertNull(result.getResolvedException(), "wrapping should not fail in the selected converter");
        assertEquals(202, result.getResponse().getStatus());
        assertEquals("present", result.getResponse().getHeader("X-Fixture"));
        assertEquals(String.valueOf(result.getResponse().getContentAsByteArray().length),
                result.getResponse().getHeader("Content-Length"));
        assertNull(result.getResponse().getHeader("Access-Control-Allow-Origin"));
        assertSuccess(result, "地微");
    }

    @Test
    void ordinaryStringsKeepTheirExistingJsonAndHeaderBehavior() throws Exception {
        MvcResult result = client.perform(get("/string")).andReturn();
        assertEquals(200, result.getResponse().getStatus());
        assertEquals("*", result.getResponse().getHeader("Access-Control-Allow-Origin"));
        assertSuccess(result, "旧格式");
    }

    @Test
    void unannotatedEntityAndExplicitEnvelopeStayUnchanged() throws Exception {
        MvcResult plain = client.perform(get("/plain")).andReturn();
        assertEquals(200, plain.getResponse().getStatus());
        assertEquals("literal", plain.getResponse().getContentAsString());
        JsonNode envelope = body(client.perform(get("/envelope")).andReturn());
        assertEquals("fixture", envelope.get("code").asText());
        assertEquals("data", envelope.get("data").asText());
        JsonNode object = body(client.perform(get("/object")).andReturn());
        assertEquals("地微", object.get("data").get("label").asText());
    }

    @Test
    void explicitNoContentStaysEmptyButOrdinaryNullStillWraps() throws Exception {
        MvcResult noContent = client.perform(get("/no-content")).andReturn();
        assertEquals(204, noContent.getResponse().getStatus());
        assertEquals("present", noContent.getResponse().getHeader("X-Fixture"));
        assertEquals(0, noContent.getResponse().getContentAsByteArray().length);

        MvcResult empty = client.perform(get("/empty").accept(MediaType.APPLICATION_JSON)).andReturn();
        assertEquals(200, empty.getResponse().getStatus());
        assertEquals(ResultCode.SUCCESS.code(), body(empty).get("code").asText());
    }

    @Test
    void explicitResetContentHasNoEnvelope() throws Exception {
        MvcResult result = client.perform(get("/reset-content").accept(MediaType.APPLICATION_JSON)).andReturn();
        assertEquals(205, result.getResponse().getStatus());
        assertEquals("present", result.getResponse().getHeader("X-Fixture"));
        assertEquals(0, result.getResponse().getContentAsByteArray().length);
    }

    @Test
    void explicitNotModifiedHasNoEnvelopeAndRetainsValidator() throws Exception {
        MvcResult result = client.perform(get("/not-modified").accept(MediaType.APPLICATION_JSON)).andReturn();
        assertEquals(304, result.getResponse().getStatus());
        assertEquals("\"fixture-v1\"", result.getResponse().getHeader("ETag"));
        assertEquals(0, result.getResponse().getContentAsByteArray().length);
    }

    private static final String VENDOR = "application/vnd.geochat.fixture+json";

    @Test
    void negotiatedVendorJsonRetainsMediaTypeAndUtf8Envelope() throws Exception {
        MvcResult result = client.perform(get("/vendor").accept(VENDOR)).andReturn();
        assertNull(result.getResolvedException());
        assertEquals(202, result.getResponse().getStatus());
        MediaType type = MediaType.parseMediaType(result.getResponse().getContentType());
        assertEquals(VENDOR, type.getType() + "/" + type.getSubtype());
        assertEquals(String.valueOf(result.getResponse().getContentAsByteArray().length),
                result.getResponse().getHeader("Content-Length"));
        JsonNode envelope = body(result);
        assertEquals(ResultCode.SUCCESS.code(), envelope.get("code").asText());
        assertEquals("地微", envelope.get("data").asText());
    }

    @Test
    void controllerVendorJsonParametersAndTextNegotiationRemainDistinct() throws Exception {
        MvcResult explicit = client.perform(get("/vendor-explicit").accept(VENDOR)).andReturn();
        MediaType type = MediaType.parseMediaType(explicit.getResponse().getContentType());
        assertEquals(VENDOR, type.getType() + "/" + type.getSubtype());
        assertEquals("1", type.getParameter("version"));
        assertEquals(StandardCharsets.UTF_8, type.getCharset());
        assertEquals("地微", body(explicit).get("data").asText());

        MvcResult rejected = client.perform(get("/vendor").accept(MediaType.TEXT_PLAIN)).andReturn();
        assertEquals(406, rejected.getResponse().getStatus());
        MvcResult plain = client.perform(get("/plain").accept(MediaType.TEXT_PLAIN)).andReturn();
        assertEquals("literal", plain.getResponse().getContentAsString());
        assertTrue(MediaType.TEXT_PLAIN.isCompatibleWith(
                MediaType.parseMediaType(plain.getResponse().getContentType())));
    }

    private static final byte[] DOWNLOAD = new byte[] {0, 0x7f, (byte) 0x80, (byte) 0xff};

    @Test
    void annotatedDownloadPreservesRawBytesAndHttpMetadata() throws Exception {
        assertTrue(ApiResultHandler.class.getProtectionDomain().getCodeSource()
                .getLocation().getPath().endsWith("cj-geochat-ability-api-1.5.2.jar"));
        MvcResult result = client.perform(get("/download").accept(MediaType.APPLICATION_OCTET_STREAM)).andReturn();
        assertNull(result.getResolvedException());
        assertEquals(202, result.getResponse().getStatus());
        assertEquals("attachment; filename=sample.bin", result.getResponse().getHeader("Content-Disposition"));
        assertEquals("application/octet-stream", result.getResponse().getContentType());
        assertEquals(String.valueOf(DOWNLOAD.length), result.getResponse().getHeader("Content-Length"));
        assertArrayEquals(DOWNLOAD, result.getResponse().getContentAsByteArray());
    }

    @Test
    void annotatedResourcePreservesWholeBodyAndMetadata() throws Exception {
        MvcResult result = client.perform(get("/resource")).andReturn();
        assertNull(result.getResolvedException());
        assertEquals(200, result.getResponse().getStatus());
        assertEquals("attachment; filename=fixture.bin", result.getResponse().getHeader("Content-Disposition"));
        assertEquals("application/octet-stream", result.getResponse().getContentType());
        assertEquals("bytes", result.getResponse().getHeader("Accept-Ranges"));
        assertEquals(String.valueOf(DOWNLOAD.length), result.getResponse().getHeader("Content-Length"));
        assertArrayEquals(DOWNLOAD, result.getResponse().getContentAsByteArray());
    }

    @Test
    void annotatedResourcePreservesSelectedSingleRange() throws Exception {
        MvcResult result = client.perform(get("/resource").header("Range", "bytes=1-2")).andReturn();
        assertNull(result.getResolvedException());
        assertEquals(206, result.getResponse().getStatus());
        assertEquals("bytes 1-2/4", result.getResponse().getHeader("Content-Range"));
        assertEquals("2", result.getResponse().getHeader("Content-Length"));
        assertEquals("attachment; filename=fixture.bin", result.getResponse().getHeader("Content-Disposition"));
        assertEquals("application/octet-stream", result.getResponse().getContentType());
        assertArrayEquals(new byte[]{0x7f, (byte) 0x80}, result.getResponse().getContentAsByteArray());
    }

    @Test
    void annotatedResourcePreservesMultipartRangesAndExactStockPayload() throws Exception {
        MvcResult stock = client.perform(get("/resource-stock").header("Range", "bytes=0-0,2-2")).andReturn();
        MvcResult marked = client.perform(get("/resource").header("Range", "bytes=0-0,2-2")).andReturn();
        assertEquals(normalizedMultipart(stock), normalizedMultipart(marked));
    }

    private String normalizedMultipart(MvcResult result) {
        assertNull(result.getResolvedException());
        assertEquals(206, result.getResponse().getStatus());
        assertEquals("bytes", result.getResponse().getHeader("Accept-Ranges"));
        assertEquals("attachment; filename=fixture.bin", result.getResponse().getHeader("Content-Disposition"));
        assertNull(result.getResponse().getHeader("Content-Range"), "only individual parts carry byte ranges");
        MediaType mediaType = MediaType.parseMediaType(result.getResponse().getContentType());
        assertEquals("multipart", mediaType.getType());
        assertEquals("byteranges", mediaType.getSubtype());
        String boundary = mediaType.getParameter("boundary");
        assertNotNull(boundary);
        assertFalse(boundary.isEmpty());
        String body = new String(result.getResponse().getContentAsByteArray(), StandardCharsets.ISO_8859_1);
        String[] parts = body.split(java.util.regex.Pattern.quote("--" + boundary), -1);
        assertEquals(4, parts.length);
        assertEquals("\r\n", parts[0]);
        assertEquals("--", parts[3]);
        assertEquals("\r\nContent-Type: application/octet-stream\r\nContent-Range: bytes 0-0/4\r\n\r\n"
                + (char) 0x00 + "\r\n", parts[1]);
        assertEquals("\r\nContent-Type: application/octet-stream\r\nContent-Range: bytes 2-2/4\r\n\r\n"
                + (char) 0x80 + "\r\n", parts[2]);
        return body.replace("--" + boundary, "--fixture-boundary");
    }

    @Test
    void annotatedUnsatisfiableResourceRangeMatchesStockStatusHeadersAndBody() throws Exception {
        MvcResult stock = client.perform(get("/resource-stock").header("Range", "bytes=9-12")).andReturn();
        MvcResult marked = client.perform(get("/resource").header("Range", "bytes=9-12")).andReturn();
        assertNull(stock.getResolvedException());
        assertNull(marked.getResolvedException());
        assertEquals(416, stock.getResponse().getStatus());
        assertEquals(stock.getResponse().getStatus(), marked.getResponse().getStatus());
        assertEquals("bytes */4", stock.getResponse().getHeader("Content-Range"));
        for (String name : new String[]{"Content-Range", "Content-Length", "Accept-Ranges", "Content-Disposition",
                "Content-Type"}) {
            assertEquals(stock.getResponse().getHeader(name), marked.getResponse().getHeader(name), name);
        }
        assertArrayEquals(stock.getResponse().getContentAsByteArray(), marked.getResponse().getContentAsByteArray());
    }

    private static void assertSuccess(MvcResult result, String value) throws Exception {
        assertTrue(MediaType.APPLICATION_JSON.isCompatibleWith(
                MediaType.parseMediaType(result.getResponse().getContentType())));
        JsonNode body = body(result);
        assertEquals(ResultCode.SUCCESS.code(), body.get("code").asText());
        assertTrue(body.get("data").isTextual());
        assertEquals(value, body.get("data").asText());
    }

    private static JsonNode body(MvcResult result) throws Exception {
        return new ObjectMapper().readTree(result.getResponse().getContentAsString(StandardCharsets.UTF_8));
    }

    @Configuration
    @EnableWebMvc
    @EnableCjApi
    static class Config {
        @Bean
        FixtureController fixtureController() {
            return new FixtureController();
        }
    }

    @RestController
    static class FixtureController {
        @ApiResult
        @GetMapping(value = "/download", produces = MediaType.APPLICATION_OCTET_STREAM_VALUE)
        ResponseEntity<byte[]> download() {
            return ResponseEntity.accepted().header("Content-Disposition", "attachment; filename=sample.bin")
                    .contentType(MediaType.APPLICATION_OCTET_STREAM).contentLength(DOWNLOAD.length).body(DOWNLOAD);
        }

        @ApiResult
        @GetMapping(value = "/resource", produces = MediaType.APPLICATION_OCTET_STREAM_VALUE)
        ResponseEntity<Resource> resource() {
            return stockResource();
        }

        @GetMapping(value = "/resource-stock", produces = MediaType.APPLICATION_OCTET_STREAM_VALUE)
        ResponseEntity<Resource> stockResource() {
            return ResponseEntity.ok().header("Content-Disposition", "attachment; filename=fixture.bin")
                    .contentType(MediaType.APPLICATION_OCTET_STREAM).body(new ByteArrayResource(DOWNLOAD));
        }

        @ApiResult
        @GetMapping("/entity")
        ResponseEntity<String> entity() {
            return ResponseEntity.accepted().header("X-Fixture", "present")
                    .contentLength("地微".getBytes(StandardCharsets.UTF_8).length).body("地微");
        }

        @ApiResult
        @GetMapping("/string")
        String string() {
            return "旧格式";
        }

        @ApiResult
        @GetMapping(value = "/vendor", produces = VENDOR)
        ResponseEntity<String> vendor() {
            return ResponseEntity.accepted()
                    .contentLength("地微".getBytes(StandardCharsets.UTF_8).length).body("地微");
        }

        @ApiResult
        @GetMapping(value = "/vendor-explicit", produces = VENDOR)
        ResponseEntity<String> vendorExplicit() {
            return ResponseEntity.ok()
                    .contentType(MediaType.parseMediaType(VENDOR + ";version=1;charset=US-ASCII")).body("地微");
        }

        @ApiResult
        @GetMapping(value = "/reset-content", produces = MediaType.APPLICATION_JSON_VALUE)
        public ResponseEntity<String> resetContent() {
            return ResponseEntity.status(205).header("X-Fixture", "present").build();
        }

        @GetMapping(value = "/not-modified", produces = MediaType.APPLICATION_JSON_VALUE)
        @ApiResult
        public ResponseEntity<String> notModified() {
            return ResponseEntity.status(304).eTag("\"fixture-v1\"").build();
        }

        @ApiResult
        @GetMapping("/no-content")
        ResponseEntity<Void> noContent() {
            return ResponseEntity.noContent().header("X-Fixture", "present").build();
        }

        @ApiResult
        @GetMapping(value = "/empty", produces = MediaType.APPLICATION_JSON_VALUE)
        ResponseEntity<String> empty() {
            return ResponseEntity.ok().build();
        }

        @GetMapping("/plain")
        ResponseEntity<String> plain() {
            return ResponseEntity.ok("literal");
        }

        @ApiResult
        @GetMapping("/envelope")
        R<String> envelope() {
            return R.of("fixture", "explicit", "data");
        }

        @ApiResult
        @GetMapping("/object")
        Object object() {
            return Collections.singletonMap("label", "地微");
        }
    }
}
