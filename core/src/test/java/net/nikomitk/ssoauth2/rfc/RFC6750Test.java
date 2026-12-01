package net.nikomitk.ssoauth2.rfc;

import net.nikomitk.ssoauth2.dto.OAuth2TokenResponse;
import net.nikomitk.ssoauth2.util.CoreUtil;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * RFC 6750 – The OAuth 2.0 Authorization Framework: Bearer Token Usage
 * <p>
 * Covered:
 * <ul>
 * <li>§4: example bearer token response</li>
 * </ul>
 */
class RFC6750Test {

    /** RFC 6750 §4 */
    @Test
    void readsTheBearerTokenResponse() throws Exception {

        final var response = CoreUtil.createObjectMapper()
                                     .readValue("""
                                             {"access_token":"mF_9.B5f-4.1JqM","token_type":"Bearer","expires_in":3600,"refresh_token":"tGzv3JOkF0XG5Qx2TlKWIA"}
                                             """, OAuth2TokenResponse.class);
        assertEquals("Bearer", response.tokenType());
        assertEquals("mF_9.B5f-4.1JqM", CoreUtil.createAccessToken(response)
                                                .value());
        assertEquals(3600, response.expiresIn());
    }

}
