package net.nikomitk.ssoauth2.tokens;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.Optional;

import static net.nikomitk.ssoauth2.util.CoreUtil.REDACTED;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class TokenTest {

    private static String b64(final String json) {

        return Base64.getUrlEncoder()
                     .withoutPadding()
                     .encodeToString(json.getBytes(StandardCharsets.UTF_8));
    }

    // ---------------------------------------------------------------- RawToken

    @Test
    void rawTokenExposesTypeAndValue() {

        final RawToken token = new RawToken("refresh_token", "secret-value");

        assertEquals("refresh_token", token.type());
        assertEquals("secret-value", token.value());
    }

    @Test
    void rawTokenRejectsNulls() {

        assertThrows(NullPointerException.class, () -> new RawToken(null, "v"));
        assertThrows(NullPointerException.class, () -> new RawToken("t", null));
    }

    @Test
    void rawTokensWithSameTypeAndValueAreEqual() {

        assertEquals(new RawToken("t", "v"), new RawToken("t", "v"));
        assertEquals(new RawToken("t", "v").hashCode(), new RawToken("t", "v").hashCode());
        assertNotEquals(new RawToken("t", "v"), new RawToken("t", "other"));
        assertNotEquals(new RawToken("t", "v"), new RawToken("other", "v"));
    }

    @Test
    void rawTokenToStringRedactsTheValue() {

        final String text = new RawToken("refresh_token", "secret-value").toString();

        assertFalse(text.contains("secret-value"));
        assertTrue(text.contains(REDACTED));
        assertTrue(text.contains("refresh_token"));
    }

    @Test
    void tokenTypeHintIsEmptyByDefault() {

        assertEquals(Optional.empty(), new RawToken("id_token", "v").tokenTypeHint());
        assertEquals(Optional.empty(), new ExpiringRawToken("access_token", "v", Instant.now()).tokenTypeHint());
    }

    // -------------------------------------------------------- ExpiringRawToken

    @Test
    void expiringRawTokenExposesTypeValueAndExpiry() {

        final Instant expiry = Instant.parse("2030-01-01T00:00:00Z");

        final ExpiringRawToken token = new ExpiringRawToken("id_token", "secret-value", expiry);

        assertEquals("id_token", token.type());
        assertEquals("secret-value", token.value());
        assertEquals(expiry, token.expiresAt());
    }

    @Test
    void expiringRawTokenRejectsNulls() {

        final Instant expiry = Instant.now();

        assertThrows(NullPointerException.class, () -> new ExpiringRawToken(null, "v", expiry));
        assertThrows(NullPointerException.class, () -> new ExpiringRawToken("t", null, expiry));
        assertThrows(NullPointerException.class, () -> new ExpiringRawToken("t", "v", null));
    }

    @Test
    void expiringRawTokenEqualityIncludesExpiry() {

        final Instant expiry = Instant.parse("2030-01-01T00:00:00Z");

        assertEquals(new ExpiringRawToken("t", "v", expiry), new ExpiringRawToken("t", "v", expiry));
        assertNotEquals(new ExpiringRawToken("t", "v", expiry), new ExpiringRawToken("t", "v", expiry.plusSeconds(1)));
    }

    @Test
    void expiringRawTokenIsNotEqualToRawTokenWithSameTypeAndValue() {

        final Instant expiry = Instant.parse("2030-01-01T00:00:00Z");

        assertNotEquals(new RawToken("t", "v"), new ExpiringRawToken("t", "v", expiry));
        assertNotEquals(new ExpiringRawToken("t", "v", expiry), new RawToken("t", "v"));
    }

    @Test
    void expiringRawTokenToStringRedactsTheValue() {

        final String text = new ExpiringRawToken("id_token", "secret-value", Instant.parse("2030-01-01T00:00:00Z")).toString();

        assertFalse(text.contains("secret-value"));
        assertTrue(text.contains(REDACTED));
        assertTrue(text.contains("2030-01-01T00:00:00Z"));
    }

    // ------------------------------------------------------------ ExpiringToken

    @Test
    void tokenIsNotExpiredBeforeExpiry() {

        final ExpiringToken token = new ExpiringRawToken("t", "v", Instant.now()
                                                                          .plusSeconds(60));

        assertFalse(token.isExpired());
    }

    @Test
    void tokenIsExpiredAfterExpiry() {

        final ExpiringToken token = new ExpiringRawToken("t", "v", Instant.now()
                                                                          .minusSeconds(1));

        assertTrue(token.isExpired());
    }

    @Test
    void leewayMakesTokenCountAsExpiredEarly() {

        final ExpiringToken token = new ExpiringRawToken("t", "v", Instant.now()
                                                                          .plusSeconds(10));

        assertFalse(token.isExpired(Duration.ofSeconds(1)));
        assertTrue(token.isExpired(Duration.ofSeconds(30)));
    }

    @Test
    void isExpiredRejectsNullLeeway() {

        final ExpiringToken token = new ExpiringRawToken("t", "v", Instant.now());

        assertThrows(NullPointerException.class, () -> token.isExpired(null));
    }

    @Test
    void remainingIsPositiveBeforeExpiryAndNegativeAfter() {

        final ExpiringToken future = new ExpiringRawToken("t", "v", Instant.now()
                                                                           .plusSeconds(60));
        final ExpiringToken past = new ExpiringRawToken("t", "v", Instant.now()
                                                                         .minusSeconds(60));

        assertTrue(future.remaining()
                         .compareTo(Duration.ZERO) > 0);
        assertTrue(future.remaining()
                         .compareTo(Duration.ofSeconds(60)) <= 0);
        assertTrue(past.remaining()
                       .isNegative());
    }

    @Test
    void remainingUntilMeasuresFromTheGivenInstant() {

        final Instant expiry = Instant.parse("2030-01-01T00:10:00Z");
        final ExpiringToken token = new ExpiringRawToken("t", "v", expiry);

        assertEquals(Duration.ofMinutes(10), token.remainingUntil(Instant.parse("2030-01-01T00:00:00Z")));
        assertEquals(Duration.ofMinutes(-5), token.remainingUntil(Instant.parse("2030-01-01T00:15:00Z")));
    }

    @Test
    void remainingUntilRejectsNull() {

        final ExpiringToken token = new ExpiringRawToken("t", "v", Instant.now());

        assertThrows(NullPointerException.class, () -> token.remainingUntil(null));
    }

    // ------------------------------------------------------------------ asJwt

    @Test
    void asJwtDecodesAJwtValueKeepingTheTokenType() {

        final String value = b64("{\"alg\":\"RS256\"}") + "." + b64("{\"iss\":\"issuer\"}") + ".c2ln";

        final Optional<Jwt> jwt = new RawToken("access_token", value).asJwt();

        assertTrue(jwt.isPresent());
        assertEquals("access_token", jwt.get()
                                        .type());
        assertEquals(value, jwt.get()
                               .value());
        assertEquals(Optional.of("issuer"), jwt.get()
                                               .issuer());
    }

    @Test
    void asJwtIsEmptyForOpaqueTokens() {

        assertEquals(Optional.empty(), new RawToken("access_token", "opaque-token-value").asJwt());
    }

}
