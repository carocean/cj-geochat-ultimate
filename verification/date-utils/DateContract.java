import cj.geochat.ability.util.DateUtils;
import java.nio.file.Path;
import java.text.ParseException;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.Date;
import java.util.Locale;
import java.util.TimeZone;

public final class DateContract {
    @FunctionalInterface interface Parse { Date get() throws ParseException; }
    static void same(Object expected, Object actual) {
        if (!expected.equals(actual)) throw new AssertionError(expected + " != " + actual);
    }
    static void rejects(Parse parser) throws Exception {
        try { parser.get(); } catch (ParseException expected) { return; }
        throw new AssertionError("Invalid wall time accepted");
    }
    public static void main(String[] args) throws Exception {
        if (args.length != 1) throw new IllegalArgumentException("Expected candidate JAR path");
        same(Path.of(args[0]).toRealPath(),
                Path.of(DateUtils.class.getProtectionDomain().getCodeSource().getLocation().toURI()).toRealPath());
        ZoneOffset utc = ZoneOffset.UTC;
        ZoneId ny = ZoneId.of("America/New_York");
        same(Instant.parse("2024-02-29T01:02:03.456Z"),
                DateUtils.dateFromLen17Strict("20240229010203456", utc).toInstant());
        same(Instant.parse("2024-02-29T06:02:03Z"),
                DateUtils.dateFromLen14Strict("20240229010203", ny).toInstant());
        same(Instant.parse("0001-01-01T00:00:00Z"),
                DateUtils.dateFromLen14Strict("00010101000000", utc).toInstant());
        rejects(() -> DateUtils.dateFromLen14Strict("00000101000000", utc));
        for (String bad : new String[]{"20230229010101", "20240230235959", "20240229240000",
                "20240229235960", "20240229010101trailing", "2024022901010", "２０２４０２２９０１０１０１", null}) {
            rejects(() -> DateUtils.dateFromLen14Strict(bad, utc));
        }
        rejects(() -> DateUtils.dateFromLen17Strict("2024022901020345", utc));
        rejects(() -> DateUtils.dateFromLen17Strict("20240229010203456 ", utc));
        rejects(() -> DateUtils.dateFromLen14Strict("20240310023000", ny));
        rejects(() -> DateUtils.dateFromLen14Strict("20241103013000", ny));
        same(Instant.parse("2024-11-03T05:30:00Z"),
                DateUtils.dateFromLen14Strict("20241103013000", ZoneOffset.ofHours(-4)).toInstant());
        same(Instant.parse("2024-11-03T06:30:00.999Z"),
                DateUtils.dateFromLen17Strict("20241103013000999", ZoneOffset.ofHours(-5)).toInstant());
        same(Instant.parse("9999-12-31T23:59:59.999Z"),
                DateUtils.dateFromLen17Strict("99991231235959999", utc).toInstant());
        same(Instant.parse("2024-03-10T07:00:00Z"),
                DateUtils.dateFromLen14Strict("20240310030000", ny).toInstant());
        rejects(() -> DateUtils.dateFromLen17Strict("20241103013000999", ny));
        ZoneId lordHowe = ZoneId.of("Australia/Lord_Howe");
        rejects(() -> DateUtils.dateFromLen14Strict("20241006021500", lordHowe));
        rejects(() -> DateUtils.dateFromLen14Strict("20240407014500", lordHowe));
        same(Instant.parse("2024-02-28T19:17:03.456Z"),
                DateUtils.dateFromLen17Strict("20240229010203456", ZoneId.of("Asia/Kathmandu")).toInstant());
        Locale.setDefault(Locale.forLanguageTag("th-TH"));
        TimeZone.setDefault(TimeZone.getTimeZone("Asia/Bangkok"));
        same(Instant.parse("2024-02-29T01:02:03Z"),
                DateUtils.dateFromLen14Strict("20240229010203", utc).toInstant());
        Locale.setDefault(Locale.ROOT);
        TimeZone.setDefault(TimeZone.getTimeZone("UTC"));
        same("20240229010203456",DateUtils.dateToLen17(Date.from(Instant.parse("2024-02-29T01:02:03.456Z"))));
        same(Instant.parse("2023-03-01T01:01:01Z"),
                DateUtils.dateFromLen14("20230229010101").toInstant());
        same(Instant.parse("2024-02-29T01:01:01Z"),
                DateUtils.dateFromLen14("20240229010101trailing").toInstant());
        System.out.println("Strict wall-time and unchanged legacy contracts passed");
    }
}
