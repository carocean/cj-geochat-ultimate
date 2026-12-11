# cj-geochat-ultimate

- [Java 17 compact date parsing and verification](docs/java17-date-utils.md) (1.5.2)

Basic Capability Project
> The auto-configuration capability makes development projects simpler and more standardized.

## 1、Compile

- Environment and version switching issues

>
Since this project is a foundational project providing capabilities for other projects, a fixed version number should be used within this project, rather than a variable. Using a variable as the version number may cause errors in downstream projects when referenced, because:
> Although the downstream projects specify a fixed version number, the referenced capability projects cannot recursively resolve the version defined by a variable, as the version number is a variable.
> Therefore, do not use Maven environment variables to switch versions.
> Solution:
> 1、Install the plugin: Maven Project Version.
> 2、In the Maven view panel on the right side of IDEA, there is an upward arrow.
> 3、Clicking the arrow will automatically update the version numbers of all projects in the workspace.

## 2、Downstream projects use

> Use Java 17 and the cj-geochat-parent 1.5.2 artifacts after installing
> this source checkout to your local Maven cache. The Git tag alone does
> not publish Maven packages or upgrade companion repositories.
> Reference the snapshot version: cj-geochat-parent-snapshot.
> Note: It is not recommended to directly reference the parent project: cj-geochat-ultimate. The reason is that if it is referenced, downstream projects will need to manually specify the version number when referencing capabilities.

- Example：

```xml

<parent>
    <groupId>cj.geochat</groupId>
    <artifactId>cj-geochat-parent</artifactId>
    <version>1.5.2</version>
</parent>
```

```xml

<parent>
    <groupId>cj.geochat</groupId>
    <artifactId>cj-geochat-parent-snapshot</artifactId>
    <version>1.5.0-SNAPSHOT</version>
</parent>
```

- Configure capabilities in the code.

> Generally, create a “config” package in the project, and under that package, create an “OpenXXXConfig” class, where “XXX” is usually the name of the capability, for example:
>
> OpenMysqlRWConfig, which enables the MySQL read-write separation capability for the project.

An example of usage is as follows:
Enabling Eureka Registration Center capability:

```java

@EnableCjEureka
@Configuration
public class OpenEurekaConfig {
}
```

Enabling remote call (Feign) capability:

```java

@EnableCjFeign
@EnableFeignClients(basePackages = "cj.geochat.test.iapp.remote")
@Configuration
public class OpenFeignConfig {
}

```

Enabling Spring Doc capability:

```java

@EnableCjSwagger
@Configuration
public class OpenSwaggerConfig {


}
```

### Java 17 compatibility in 1.5.1

See the [Feign and MinIO compatibility notes](docs/java17-1.5.1-compatibility.md)
for scope, dependency changes, and downstream verification.
See also the [changelog](CHANGELOG.md).

For a no-registry, offline build rehearsal of the 1.5.1 source and its
companions, see the [local Java 17 bootstrap](docs/java17-local-bootstrap.md).

### Java 17 API envelope verification

See [response wrapping and thin-consumer tests](docs/java17-api-consumer.md)
for the 1.5.2 Spring MVC behavior and a local reproduction.

The [Java 17 WebSocket startup verification](docs/java17-websocket-consumer.md)
covers standalone workers and servlet endpoint registration against the packaged ability.

See [Java 17 OpenAPI metadata](docs/java17-swagger-metadata.md) for the
1.5.2 metadata defaults and the packaged-consumer test.
