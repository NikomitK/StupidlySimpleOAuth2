package net.nikomitk.ssoauth2.tokens;

import lombok.NonNull;
import org.jetbrains.annotations.NotNull;

import java.time.Duration;
import java.time.Instant;

/**
 * A {@link Token} whose expiry is known.
 * Tokens without a known expiry (for example refresh tokens or tokens of unknown type) do not implement this interface.
 * <p>
 * Whether a token drives a refresh is decided by the flow, not by this interface: only the access token's expiry does.
 */
public interface ExpiringToken extends Token {

    /**
     * Returns the instant at which this token expires.
     *
     * @return the expiry instant
     */
    @NotNull
    Instant expiresAt();

    /**
     * Checks whether this token has expired.
     *
     * @return true if the token has expired, false otherwise
     */
    default boolean isExpired() {

        return isExpired(Duration.ZERO);
    }

    /**
     * Checks whether this token has expired or will expire within the given leeway.
     *
     * @param leeway the safety margin to apply
     * @return true if the token is expired or expires within the leeway, false otherwise
     */
    default boolean isExpired(@NonNull Duration leeway) {

        return Instant.now()
                      .plus(leeway)
                      .isAfter(expiresAt());
    }

    /**
     * Returns the time remaining until this token expires, measured from now.
     *
     * @return the remaining time, negative if the token has already expired
     */
    default Duration remaining() {

        return Duration.between(Instant.now(), expiresAt());
    }

    /**
     * Returns the time remaining until this token expires, measured from the given instant.
     *
     * @param instant the instant to measure from
     * @return the remaining time, negative if the token expires before the given instant
     */
    default Duration remainingUntil(@NonNull Instant instant) {

        return Duration.between(instant, expiresAt());
    }

}
