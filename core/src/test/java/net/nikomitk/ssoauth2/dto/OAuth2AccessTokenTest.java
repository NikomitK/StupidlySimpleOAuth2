package net.nikomitk.ssoauth2.dto;

import net.nikomitk.ssoauth2.tokens.ExpiringToken;
import net.nikomitk.ssoauth2.tokens.OAuth2AccessToken;

import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.Optional;

import static net.nikomitk.ssoauth2.util.CoreUtil.REDACTED;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class OAuth2AccessTokenTest {

    private static final Instant EXPIRY = Instant.parse("2030-01-01T00:00:00Z");

    @Test
    void tokenTypeHintIsAccessToken() {

        assertEquals(Optional.of("access_token"), new OAuth2AccessToken("value", EXPIRY).tokenTypeHint());
    }

    @Test
    void typeIsAccessToken() {

        assertEquals("access_token", new OAuth2AccessToken("value", EXPIRY).type());
    }

    @Test
    void exposesValueAndExpiry() {

        final OAuth2AccessToken token = new OAuth2AccessToken("value", EXPIRY);

        assertEquals("value", token.value());
        assertEquals(EXPIRY, token.expiresAt());
    }

    @Test
    void isAnExpiringToken() {

        assertInstanceOf(ExpiringToken.class, new OAuth2AccessToken("value", EXPIRY));
    }

    @Test
    void rejectsNulls() {

        assertThrows(NullPointerException.class, () -> new OAuth2AccessToken(null, EXPIRY));
        assertThrows(NullPointerException.class, () -> new OAuth2AccessToken("value", null));
    }

    @Test
    void equalityIncludesValueAndExpiry() {

        assertEquals(new OAuth2AccessToken("value", EXPIRY), new OAuth2AccessToken("value", EXPIRY));
        assertNotEquals(new OAuth2AccessToken("value", EXPIRY), new OAuth2AccessToken("other", EXPIRY));
        assertNotEquals(new OAuth2AccessToken("value", EXPIRY), new OAuth2AccessToken("value", EXPIRY.plusSeconds(1)));
    }

    @Test
    void toStringRedactsTheValue() {

        final String text = new OAuth2AccessToken("secret-value", EXPIRY).toString();

        assertFalse(text.contains("secret-value"));
        assertTrue(text.contains(REDACTED));
    }

}
