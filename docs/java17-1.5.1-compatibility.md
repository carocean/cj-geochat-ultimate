# Java 17 Ultimate 1.5.1 compatibility

This change set is for the Java 17 framework and its Spring Cloud consumers.
It does not modify the parallel Java 8 line.

- The MinIO ability now depends on its own reactor's MinIO utility instead of
  requiring the historical Java 8 utility at version `1.0.0`. The public JVM
  descriptors checked for path and quota types are unchanged; the Java 17
  artifact is not a replacement for the Java 8 binary.
- Inheritable composed Feign mappings such as `@GetMapping` and
  `@PostMapping` are accepted through the existing contract. The
  [Feign regression notes](java17-1.5.1-composed-feign.md) describe the
  behavior and the response-envelope compatibility case.

A MinIO-only application no longer gets `aspectjrt` as an incidental
transitive dependency. Applications that directly use AspectJ should declare
their appropriate, managed runtime or starter explicitly and retest. The
MyBatis ability already declares `spring-boot-starter-aop`; that separate path
still supplies `aspectjweaver`. This change neither adds AspectJ to all
consumers nor addresses nested read-only contexts.

## Verification and upgrades

Use JDK 17 and Maven 3.9.11 with an isolated local cache. For an offline
checkout where required third-party dependencies are already available:

```sh
mvn -B -o -Ddockerfile.skip=true -DskipDocker=true -DskipDockerBuild=true \
  -DskipDockerPush=true -DskipDockerTag=true clean install
```

Run the UC middleware and OAuth2 reference reactor against the same Ultimate
candidate coordinate; the OAuth2 reactor must use the matching UC version.
Check the final executable archives rather than inferring their dependencies
from successful compilation. The downstream builds do not start Redis,
OAuth2 or any MinIO service. The MinIO check covers loading, path parsing and
quota calculations locally, not storage interoperability.

This source version uses Ultimate `1.5.1` and was verified with a local UC
`2.0.6` build. These results do not imply package publication, deployment,
or upstreaming of local downstream test pins. A package release, if planned
separately, must check the target registry and never overwrite existing bytes.
