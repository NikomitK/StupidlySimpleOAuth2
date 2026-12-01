package net.nikomitk.ssoauth2.rfc;

import net.nikomitk.ssoauth2.dto.OAuth2ErrorCode;
import net.nikomitk.ssoauth2.dto.OAuth2TokenResponse;
import net.nikomitk.ssoauth2.util.CoreUtil;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * RFC 6749 – The OAuth 2.0 Authorization Framework
 * <p>
 * Covered:
 * <ul>
 * <li>§1.9: protocol parameter names and values are case sensitive</li>
 * <li>§5.1: successful token response, in particular {@code expires_in}</li>
 * </ul>
 */
class RFC6749Test {

    /** RFC 6749 §5.1 */
    @Test
    void zeroSecondLifetimeHasAlreadyElapsedWhenTheResponseIsRead() throws Exception {

        final var response = CoreUtil.createObjectMapper()
                                     .readValue("""
                                             {"access_token":"sample","token_type":"Bearer","expires_in":0}
                                             """, OAuth2TokenResponse.class);
        assertTrue(CoreUtil.createAccessToken(response)
                           .isExpired());
    }

    /** RFC 6749 §1.9 */
    @Test
    void errorValuesAreCaseSensitive() {

        assertNotEquals(OAuth2ErrorCode.INVALID_GRANT, OAuth2ErrorCode.fromString("Invalid_Grant"));
    }

    /** RFC 6749 §5.1 */
    @Test
    void positiveLifetimeDeterminesExpiryInSeconds() throws Exception {

        final var response = CoreUtil.createObjectMapper()
                                     .readValue("""
                                             {"access_token":"sample","token_type":"Bearer","expires_in":60}
                                             """, OAuth2TokenResponse.class);
        assertEquals(response.receivedAt()
                             .plusSeconds(60), CoreUtil.createAccessToken(response)
                                                       .expiresAt());
    }

    /** RFC 6749 §5.1 */
    @Test
    void omittedLifetimeDoesNotImplyExpiryAtReceipt() throws Exception {

        // Section 5.1 permits omission. This client has no provider-specific lifetime configured.
        final var response = CoreUtil.createObjectMapper()
                                     .readValue("""
                                             {"access_token":"sample","token_type":"Bearer"}
                                             """, OAuth2TokenResponse.class);
        assertTrue(CoreUtil.createAccessToken(response)
                           .expiresAt()
                           .isAfter(response.receivedAt()));
    }

}
