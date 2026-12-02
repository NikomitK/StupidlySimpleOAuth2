package net.nikomitk.ssoauth2.dto;

import net.nikomitk.ssoauth2.tokens.ExpiringToken;
import net.nikomitk.ssoauth2.tokens.OAuth2RefreshToken;

import org.junit.jupiter.api.Test;

import java.util.Optional;

import static net.nikomitk.ssoauth2.util.CoreUtil.REDACTED;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class OAuth2RefreshTokenTest {

    @Test
    void tokenTypeHintIsRefreshToken() {

        assertEquals(Optional.of("refresh_token"), new OAuth2RefreshToken("value").tokenTypeHint());
    }

    @Test
    void typeIsRefreshToken() {

        assertEquals("refresh_token", new OAuth2RefreshToken("value").type());
    }

    @Test
    void exposesValue() {

        assertEquals("value", new OAuth2RefreshToken("value").value());
    }

    @Test
    void isNotAnExpiringToken() {

        assertFalse(new OAuth2RefreshToken("value") instanceof ExpiringToken);
    }

    @Test
    void rejectsNull() {

        assertThrows(NullPointerException.class, () -> new OAuth2RefreshToken(null));
    }

    @Test
    void equalityIsBasedOnValue() {

        assertEquals(new OAuth2RefreshToken("value"), new OAuth2RefreshToken("value"));
        assertNotEquals(new OAuth2RefreshToken("value"), new OAuth2RefreshToken("other"));
    }

    @Test
    void toStringRedactsTheValue() {

        final String text = new OAuth2RefreshToken("secret-value").toString();

        assertFalse(text.contains("secret-value"));
        assertTrue(text.contains(REDACTED));
    }

}
