package cj.geochat.ability.util;

import java.text.ParseException;
import java.text.SimpleDateFormat;
import java.time.LocalDateTime;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeFormatterBuilder;
import java.time.format.DateTimeParseException;
import java.time.format.ResolverStyle;
import java.time.temporal.ChronoField;
import java.util.Date;
import java.util.List;
import java.util.Locale;
import java.util.Objects;

public class DateUtils {
    private static final DateTimeFormatter STRICT_LEN_14 = strictFormatter(false);
    private static final DateTimeFormatter STRICT_LEN_17 = strictFormatter(true);

    private static DateTimeFormatter strictFormatter(boolean millis) {
        // Use adjacent fixed-width values: Java 8's compact pattern parser
        // does not reliably parse the adjacent fraction in uuuuMMddHHmmssSSS.
        DateTimeFormatterBuilder fields = new DateTimeFormatterBuilder()
                .appendValue(ChronoField.YEAR, 4)
                .appendValue(ChronoField.MONTH_OF_YEAR, 2)
                .appendValue(ChronoField.DAY_OF_MONTH, 2)
                .appendValue(ChronoField.HOUR_OF_DAY, 2)
                .appendValue(ChronoField.MINUTE_OF_HOUR, 2)
                .appendValue(ChronoField.SECOND_OF_MINUTE, 2);
        if (millis) {
            fields.appendValue(ChronoField.MILLI_OF_SECOND, 3);
        }
        return fields.toFormatter(Locale.ROOT).withResolverStyle(ResolverStyle.STRICT);
    }

    /** Parse an exact 14-digit local time with an explicit, unambiguous zone. */
    public static Date dateFromLen14Strict(String input, ZoneId zone) throws ParseException {
        return strictDate(input, zone, 14, STRICT_LEN_14);
    }

    /** Parse an exact 17-digit local time with an explicit, unambiguous zone. */
    public static Date dateFromLen17Strict(String input, ZoneId zone) throws ParseException {
        return strictDate(input, zone, 17, STRICT_LEN_17);
    }

    private static Date strictDate(String input, ZoneId zone, int width, DateTimeFormatter formatter)
            throws ParseException {
        Objects.requireNonNull(zone, "zone");
        if (input == null || input.length() != width) {
            throw new ParseException("Expected exactly " + width + " ASCII digits", 0);
        }
        for (int i = 0; i < width; i++) {
            char digit = input.charAt(i);
            if (digit < '0' || digit > '9') {
                throw new ParseException("Expected an ASCII digit", i);
            }
        }
        final LocalDateTime time;
        try {
            time = LocalDateTime.parse(input, formatter);
        } catch (DateTimeParseException e) {
            throw new ParseException("Invalid calendar date or time", Math.max(0, e.getErrorIndex()));
        }
        if (time.getYear() < 1) {
            throw new ParseException("Year must be between 0001 and 9999", 0);
        }
        List<ZoneOffset> offsets = zone.getRules().getValidOffsets(time);
        if (offsets.size() != 1) {
            throw new ParseException("Local time is missing or ambiguous in this zone", 0);
        }
        return Date.from(time.toInstant(offsets.get(0)));
    }

    public static String dateToLen17(Date date) {
        SimpleDateFormat format = new SimpleDateFormat("yyyyMMddHHmmssSSS");
        return format.format(date);
    }

    public static String dateToLen14(Date date) {
        SimpleDateFormat format = new SimpleDateFormat("yyyyMMddHHmmss");
        return format.format(date);
    }

    public static Date dateFromLen17(String len17) throws ParseException {
        SimpleDateFormat format = new SimpleDateFormat("yyyyMMddHHmmssSSS");
        return format.parse(len17);
    }

    public static Date dateFromLen14(String len14) throws ParseException {
        SimpleDateFormat format = new SimpleDateFormat("yyyyMMddHHmmss");
        return format.parse(len14);
    }
}
