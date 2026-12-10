# Composed Feign method mappings in 1.5.1

In the Java 17 Ultimate adapter, `GeochatSpringMvcContract` now discovers
direct and composed Spring MVC method annotations. This keeps support for
Feign interfaces extending multiple interfaces. The Feign parser still owns
validation of the mapping; the patch does not add interface-level mappings,
external routing, or support for Java 8.

`ResultDecoder` is deliberately unchanged: direct `@RequestMapping` returning
a typed payload still uses the existing response-envelope convention. A
composed method does not acquire that convention from this contract fix;
its body goes through the existing delegated response decoder.

## Verification

Use JDK 17 and run from the Ultimate repository root:

```sh
mvn -pl cj-geochat-ability-feign -am test
```

`ComposedFeignMappingTest` sends real loopback calls to inherited GET, POST
and legacy direct mappings on a client extending two interfaces. It also
checks the local default method; no registry or remote service is required.
The pinned baseline passes the legacy call but fails at the composed GET,
before it can reach the HTTP server. The candidate passes the same test.
Source verification only: no package registry or service deployment is involved.
