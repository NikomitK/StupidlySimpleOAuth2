package net.nikomitk.ssoauth2.rfc;

import net.nikomitk.ssoauth2.dto.OAuth2ErrorCode;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertNotEquals;

/**
 * RFC 9449 – OAuth 2.0 Demonstrating Proof of Possession (DPoP)
 * <p>
 * Covered:
 * <ul>
 * <li>§8: the {@code use_dpop_nonce} token endpoint error</li>
 * </ul>
 */
class RFC9449Test {

    /** RFC 9449 §8 */
    @Test
    void registeredErrorIsRecognizedAsStandardized() {

        assertNotEquals(OAuth2ErrorCode.NOT_STANDARDIZED_ERROR, OAuth2ErrorCode.fromString("use_dpop_nonce"));
    }

}
