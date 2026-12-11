# Java 17 WebSocket ability startup (1.5.2)

`@EnableCjWebsocket` can be shared by a servlet application and a worker.
The worker does not create a servlet WebSocket exporter. A servlet application
still gets the default exporter unless it declares its own. The default import
is deferred so an application exporter declared in the same configuration is
visible when Spring evaluates the missing-bean condition.

Verify with Java 17 and Maven, against the installed thin JAR and Boot 3.1.2.
Use a disposable Maven repository with the required dependencies already cached
for an offline run:

```sh
mvn -o -Dmaven.repo.local="$CHECK_M2" -pl cj-geochat-ability-websocket -am -DskipTests install
mvn -o -Dmaven.repo.local="$CHECK_M2" -f verification/java17-websocket-consumer/pom.xml test
```

The checks start actual Spring application contexts. In the two servlet
contexts, a mock ServletContext and a recording Jakarta ServerContainer assert
successful endpoint registration and the exact exporter count. The third
check starts a non-web context without a container and verifies the absence of
an exporter. The fixture does not open a network listener or verify a deployed
container, a WebSocket handshake, or authorization.
