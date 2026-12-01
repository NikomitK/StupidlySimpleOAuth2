package net.nikomitk.ssoauth2.tokens;

import lombok.EqualsAndHashCode;
import lombok.Getter;
import lombok.NonNull;
import lombok.experimental.Accessors;

import java.time.Instant;

/**
 * A {@link RawToken} with a known expiry.
 * Also serves as the fallback for token types this library does not know when a stored expiry is present.
 */
@Accessors(fluent = true)
@Getter
@EqualsAndHashCode(callSuper = true)
public class ExpiringRawToken extends RawToken implements ExpiringToken {

    /**
     * Creates an expiring token.
     *
     * @param type      the token type name
     * @param value     the raw token value
     * @param expiresAt the instant at which the token expires
     */
    public ExpiringRawToken(@NonNull String type, @NonNull String value, @NonNull Instant expiresAt) {

        super(type, value);
        this.expiresAt = expiresAt;
    }

    @NonNull
    private final Instant expiresAt;

    @Override
    public String toString() {

        return "ExpiringRawToken [expiresAt=" + expiresAt + ", super=" + super.toString() + "]";
    }

}
