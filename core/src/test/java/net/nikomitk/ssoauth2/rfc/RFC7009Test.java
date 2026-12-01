package net.nikomitk.ssoauth2.rfc;

import net.nikomitk.ssoauth2.dto.OAuth2ErrorCode;
import net.nikomitk.ssoauth2.util.CoreUtil;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;

/**
 * RFC 7009 – OAuth 2.0 Token Revocation
 * <p>
 * Covered:
 * <ul>
 * <li>§2.2.1: error response, which extends the token endpoint error format</li>
 * </ul>
 */
class RFC7009Test {

    /** RFC 7009 §2.2.1 */
    @Test
    void parsesUnsupportedTokenTypeFromARevocationError() {

        final var error = CoreUtil.parseErrorResponse("""
                {"error":"unsupported_token_type","error_description":"Only refresh tokens may be revoked"}
                """, CoreUtil.createObjectMapper());
        assertNotNull(error);
        assertEquals(OAuth2ErrorCode.UNSUPPORTED_TOKEN_TYPE, error.error());
        assertEquals("Only refresh tokens may be revoked", error.errorDescription());
    }

}
