# Java 17 compact date parsing (1.5.2)

For input where guessing would alter the recorded instant, use
`DateUtils.dateFromLen14Strict(text, zone)` for `yyyyMMddHHmmss`, or
`dateFromLen17Strict(text, zone)` to include three millisecond digits.
For example, parsing `20240229010203456` with `ZoneOffset.UTC`
yields `2024-02-29T01:02:03.456Z`.

An explicit non-null zone is required. Strict methods accept exactly the
specified count of ASCII digits, use proleptic ISO dates (years 0001 through
9999), and report invalid text, skipped local times, and repeated local times
as `ParseException`. Pass a fixed offset when the input's offset is known
and a regional clock time is ambiguous. The old lenient parser and formatter
still use JVM locale and time zone defaults; they are not guaranteed inverses
of the strict methods for historical dates or non-default locales.

## Verify from a packaged artifact

From this Java 17 repository with Maven and a pre-populated dependency cache:

```sh
mvn -o -pl cj-geochat-ability-util -am -DskipTests package
jar="$PWD/cj-geochat-ability-util/target/cj-geochat-ability-util-1.5.2.jar"
classes=$(mktemp -d)
javac -cp "$jar" -d "$classes" verification/date-utils/DateContract.java
java -cp "$classes:$jar" DateContract "$jar"
```

The consumer verifies the actual code source is the packaged JAR. It checks
leap dates, exact lengths, default independence, daylight-saving gaps and
overlaps (including a half-hour transition), and a quarter-hour UTC offset.
This does not change a dependency version, publish a package, or modify
Java 8 or any downstream source.
