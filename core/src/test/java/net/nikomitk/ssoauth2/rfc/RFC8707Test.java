package net.nikomitk.ssoauth2.rfc;

import net.nikomitk.ssoauth2.dto.OAuth2ErrorCode;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertNotEquals;

/**
 * RFC 8707 – Resource Indicators for OAuth 2.0
 * <p>
 * Covered:
 * <ul>
 * <li>§2: the {@code invalid_target} error</li>
 * <li>§5.2: registration of the error</li>
 * </ul>
 */
class RFC8707Test {

    /** RFC 8707 §2 and §5.2 */
    @Test
    void registeredErrorIsRecognizedAsStandardized() {

        assertNotEquals(OAuth2ErrorCode.NOT_STANDARDIZED_ERROR, OAuth2ErrorCode.fromString("invalid_target"));
    }

}
