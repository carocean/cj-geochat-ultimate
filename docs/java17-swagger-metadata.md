# Java 17 OpenAPI metadata (1.5.2)

Applications importing `@EnableCjSwagger` may omit `appdoc.info`. The
generated OpenAPI Info uses `GeoChat API` as its fallback title and
`unspecified` as its fallback document version. Missing, empty or
whitespace-only title/version fields use those defaults independently.
`unspecified` is not the framework's release number. Set the public API's
own version explicitly for a deployed service:

```yaml
appdoc:
  info:
    title: Example GeoChat API
    version: "2026.12"
    description: Example service
```

Explicit title, version, description, summary, contact, license and external
documentation remain supported. This change does not enable Swagger in an
application that has not opted in or change authentication settings.

## Grouped documentation and scheme placement

An HTTP bearer documentation scheme can omit its location:

    appdoc:
      token:
        name: exampleBearer
        type: http
        scheme: bearer
    springdoc:
      group-configs:
        - group: example-api
          paths-to-match:
            - /example/**

An omitted location no longer prevents the grouped servlet application
context from starting. The scheme and its documentation requirements are
still generated; no separate reusable parameter is fabricated when the
location is absent. An API key still requires appdoc.token.in (header,
query or cookie); a missing location is reported as a configuration error,
not an internal null error. Explicit locations use canonical lowercase
OpenAPI spelling in the reusable parameter. This changes documentation
metadata only, not authentication enforcement.

## Reproduce

From the repository root using JDK 17 and Maven:

```sh
mvn -pl cj-geochat-ability-swagger -am -DskipTests install
mvn -f verification/java17-swagger-consumer/pom.xml test
```

The second invocation is an external consumer build. It loads the installed
thin JAR, imports the annotation, and inspects the OpenAPI bean from a real
Spring context with no, partial, or explicit properties. Its grouped cases
invoke a real SpringDoc servlet controller at /v3/api-docs/fixture-docs
through MockMvc and verify group path filtering, optional HTTP bearer
placement, explicit and missing API key placement, operation documentation,
and tokenless behavior. There is no socket listener. Knife4j browser UI,
deployed authentication and Java 8 remain out of scope.
