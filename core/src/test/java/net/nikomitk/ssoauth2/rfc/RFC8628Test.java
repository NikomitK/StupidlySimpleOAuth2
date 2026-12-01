package net.nikomitk.ssoauth2.rfc;

import net.nikomitk.ssoauth2.dto.OAuth2ErrorCode;
import net.nikomitk.ssoauth2.util.CoreUtil;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;

/**
 * RFC 8628 – OAuth 2.0 Device Authorization Grant
 * <p>
 * Covered:
 * <ul>
 * <li>§3.5: device access token error responses</li>
 * </ul>
 */
class RFC8628Test {

    /** RFC 8628 §3.5 */
    @ParameterizedTest
    @CsvSource({"authorization_pending, AUTHORIZATION_PENDING", "slow_down, SLOW_DOWN", "access_denied, ACCESS_DENIED", "expired_token, EXPIRED_TOKEN"})
    void decodesDeviceAuthorizationError(final String wireValue, final OAuth2ErrorCode expected) {

        final var response = CoreUtil.parseErrorResponse("{\"error\":\"" + wireValue + "\"}", CoreUtil.createObjectMapper());
        assertNotNull(response);
        assertEquals(expected, response.error());
    }

}
