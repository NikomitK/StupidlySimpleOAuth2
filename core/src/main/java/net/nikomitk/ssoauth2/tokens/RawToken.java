package net.nikomitk.ssoauth2.tokens;

import lombok.AllArgsConstructor;
import lombok.EqualsAndHashCode;
import lombok.Getter;
import lombok.NonNull;
import lombok.experimental.Accessors;

import static net.nikomitk.ssoauth2.util.CoreUtil.REDACTED;

/**
 * A token of any type without a known expiry, holding only its type name and raw value.
 * Also serves as the fallback for token types this library does not know, so that they survive a persistence round trip unchanged.
 * The value is redacted in {@link #toString()}.
 */
@AllArgsConstructor
@Accessors(fluent = true)
@Getter
@EqualsAndHashCode
public class RawToken implements Token {

    @NonNull
    private final String type;
    @NonNull
    private final String value;

    @Override
    public String toString() {

        return "RawToken [type=" + type + ", value=" + REDACTED + "]";
    }

}
