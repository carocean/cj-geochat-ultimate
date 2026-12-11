# Changelog

## 1.5.2 (Java 17)
- Preserve raw annotated Java 17 MVC downloads and stock resource ranges
  when the selected converter writes bytes or resources. See the
  [packaged consumer verification](docs/java17-api-consumer.md#native-binary-downloads-and-ranges-152).

- Java 17 WebSocket ability: skip servlet exporter in non-web workers and let
  application-defined exporters take precedence. See [packaged startup checks](docs/java17-websocket-consumer.md).

- Add opt-in strict 14- and 17-digit local time parsing with an explicit
  zone on the Java 17 util ability; the legacy date methods are unchanged.

- Keep Java 17 annotated Spring MVC string entities compatible with the
  selected message converter, retain vendor JSON parameters, and leave
  explicit HTTP 204 responses bodyless.

- Make the Java 17 source-release companion build reproducible from pinned
  Git revisions and a staged third-party cache, without publishing Maven
  packages or changing the upstream companion versions.

- Grouped OpenAPI HTTP authentication schemes no longer require a location;
  API-key schemes still require an explicit valid location.
- Release only Java 17 source. This tag does not publish Maven packages
  or migrate the independent UC and OAuth2 companion repositories.

## 1.5.1 (Java 17)

- Recognize inherited composed Feign GET/POST mappings while retaining
  decoding of legacy response envelopes.
- Resolve the MinIO utility from the Java 17 reactor instead of the older
  Java 8 artifact. MinIO-only consumers no longer get AspectJ incidentally;
  consumers that directly use it should declare the appropriate runtime.

The Java 8 line has not changed. See [compatibility and verification](docs/java17-1.5.1-compatibility.md).
