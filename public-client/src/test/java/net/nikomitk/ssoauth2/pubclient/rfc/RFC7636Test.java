package net.nikomitk.ssoauth2.pubclient.rfc;

import net.nikomitk.ssoauth2.exception.StandardValidationException;
import net.nikomitk.ssoauth2.security.PKCE;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Base64;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * RFC 7636 – Proof Key for Code Exchange by OAuth Public Clients
 * <p>
 * These tests observe the behavior at the authorization and token endpoints.
 * <p>
 * Covered:
 * <ul>
 * <li>§4.2: code challenge</li>
 * <li>§4.3: authorization request</li>
 * <li>§4.4: authorization response</li>
 * <li>§4.5: access token request</li>
 * </ul>
 */
class RFC7636Test extends AuthorizationFlowFixture {

    /** RFC 7636 §4.2 and §4.5 */
    @Test
    void sendsTheVerifierThatProducedThisRequestsS256Challenge() throws Exception {

        final var authorization = start();
        final var request = exchangeCode(authorization, TOKEN_RESPONSE);
        final String verifier = parameters(request.getBody()
                                                  .utf8()).get("code_verifier");
        assertTrue(verifier.matches("[A-Za-z0-9._~-]{43,128}"));
        final byte[] digest = MessageDigest.getInstance("SHA-256")
                                           .digest(verifier.getBytes(StandardCharsets.US_ASCII));
        assertEquals("S256", authorization.get("code_challenge_method"));
        assertEquals(Base64.getUrlEncoder()
                           .withoutPadding()
                           .encodeToString(digest), authorization.get("code_challenge"));
    }

    /** RFC 7636 §4.2 */
    @Test
    void s256CapableClientCannotEmitAPlainChallenge() {

        final Map<String, String> request;
        try {
            request = start(endpoint("/authorize", server.url("/revoke")
                                                         .toString()), PKCE.PLAIN);
        } catch (final IllegalArgumentException | UnsupportedOperationException
                | StandardValidationException rejectedConfiguration) {
            return;
        }
        assertEquals("S256", request.get("code_challenge_method"));
    }

}
