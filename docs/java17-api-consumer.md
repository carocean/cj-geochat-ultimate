# Java 17 API envelope compatibility

_1.5.2._ `cj-geochat-ability-api` wraps a controller response only when
the controller or method uses `@ApiResult`. When Spring selects a string
converter for an annotated endpoint (including a string inside
`ResponseEntity`), the advice supplies a single UTF-8 JSON envelope as a
string. The controller's status and other headers remain in place; an old
raw-body length is not reused. A negotiated concrete `application/*+json`
type keeps its subtype and parameters, with UTF-8 for the encoded envelope.

Explicit HTTP 204 remains bodyless. An ordinary 200/null response can still
produce a success envelope when JSON is selected. Unannotated text and an
explicit envelope retain their existing behavior. No default API opt-in or
existing bare-string header behavior changes.

## Reproduce with an independent packaged consumer

From this checkout, using JDK 17 and a disposable local Maven repository:

```sh
local_repo="$(mktemp -d)"
mvn -Dmaven.repo.local="$local_repo" -pl cj-geochat-ability-api -am \
  -DskipTests install
mvn -Dmaven.repo.local="$local_repo" \
  -f verification/java17-api-consumer/pom.xml test
```

An already warmed local repository can be used with `-o` in both commands.
The JUnit fixture imports the actual ability through `@EnableCjApi`, checks
that its advice came from the installed thin JAR, and runs the Spring MVC
dispatcher and converters via MockMvc. It covers an explicit and a negotiated
vendor type, UTF-8 data and length, a typed string entity, the preexisting
plain-string path, explicit 204/ordinary null, and unannotated passthrough.
It starts no listener and is not a real deployment, proxy, browser, Java 8,
or downstream application test. No artifact or tag is published by these
commands.

### Bodyless MVC statuses (1.5.2)

`@ApiResult` leaves explicit 204, 205 and 304 responses empty even when
Spring has selected a converter for a JSON-capable `String` return type.
This avoids adding a success envelope to reset or cache validation responses.
The declared status and headers, including a 304 validator, remain untouched.
Ordinary 200/null and annotated nonempty JSON retain their existing wrapping.
The packaged MockMvc consumer covers the explicit 205 and 304 cases; this
is not a socket-level or proxy test.

See RFC 9110 [205 Reset Content](https://www.rfc-editor.org/rfc/rfc9110.html#section-15.3.6)
and [304 Not Modified](https://www.rfc-editor.org/rfc/rfc9110.html#section-15.4.5).

### Native binary downloads and ranges (1.5.2)

If Spring selects its stock byte-array, resource, or resource-region
converter, `@ApiResult` leaves the selected body unchanged. It does not
insert a JSON envelope where the converter expects raw bytes, a resource,
or one or more byte ranges. Controller content type, disposition, and
length are preserved where supplied; range status, headers, and multipart
boundaries are left to Spring MVC. A JSON converter's wrapping behavior
has not changed.

The independent packaged fixture covers a byte-array attachment, a whole
resource, single- and multi-range 206 responses, and unsatisfiable 416
parity with an unannotated endpoint. It checks exact binary content and
normalizes only the generated multipart boundary for comparison. These
checks use the stock converters in MockMvc, not a deployed listener,
proxy, streaming workload, or custom converter.
