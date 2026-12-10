# Changelog

## 1.5.1 (Java 17)

- Recognize inherited composed Feign GET/POST mappings while retaining
  decoding of legacy response envelopes.
- Resolve the MinIO utility from the Java 17 reactor instead of the older
  Java 8 artifact. MinIO-only consumers no longer get AspectJ incidentally;
  consumers that directly use it should declare the appropriate runtime.

The Java 8 line has not changed. See [compatibility and verification](docs/java17-1.5.1-compatibility.md).
