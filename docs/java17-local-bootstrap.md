# Local Java 17 companion build (Unreleased tooling)

The Git source tag `v-1.5.1` does not publish Maven packages. This offline
rehearsal installs the chain only into a new scratch Maven cache. It is useful
when testing a consumer against the same source and downstream pins already
used for the 1.5.1 compatibility check.

| Sources | Pinned Git commit | Scratch build versions |
| --- | --- | --- |
| `carocean/cj-geochat-ultimate` | `57e7037bc5c7a8c2db3bacbd072ea113d028afa9` | Ultimate `1.5.1`, unchanged |
| `carocean/cj-geochat-uc` | `11adc7874350beea9dd95883df984afda6bc94b3` | UC `2.0.6` and Ultimate `1.5.1` |
| `carocean/cj-geochat-oauth2` | `20d06e0e36920fd24c1885846aeca7ce5bfa9a19` | OAuth2 `1.0.0`, using scratch UC `2.0.6` and Ultimate `1.5.1` |

Use JDK 17, Maven 3.9.11, Git, Bash, tar, and Python 3. The three input Git
repositories must already contain the pinned commits. A trusted Maven cache
staged from Maven Central under the mirror ID `central-only` must already
contain the third-party dependencies and plugins. The helper intentionally
does not fetch missing artifacts. The last argument must name a new directory
outside all inputs, with space for a cache copy and build artifacts.

From this tooling checkout, with `JAVA_HOME` set and Maven on `PATH`:

```sh
bash tools/local-java17-companions.sh \
  /path/to/cj-geochat-ultimate /path/to/cj-geochat-uc \
  /path/to/cj-geochat-oauth2 /path/to/staged-maven-cache \
  /path/to/new/java17-local-proof
```

Set `MAVEN=/path/to/mvn` if necessary. The helper archives the exact Git
revisions rather than using current working files. It copies the staged
cache excluding `cj/geochat`, so framework artifacts must be built locally,
and adjusts only the expected version tags in the extracted companions.
It then runs `clean install` in build order using Maven offline and disables
Docker goals. Existing working trees, the staging cache, and the default
Maven repository are not used as output. Missing dependencies fail with the
relevant project log; stage the missing Central dependency in the trusted
cache separately rather than changing a source pin.

The scratch output includes the three build logs, exact source revisions, and
an audit comparing 60 embedded project dependencies in seven executable
archives to their scratch Maven JARs. Use that scratch cache explicitly with
`-Dmaven.repo.local=/path/to/new/java17-local-proof/m2` when testing a
consumer. This test does not download project binaries, publish packages,
change upstream downstream POMs, start services, or accept a deployment.
