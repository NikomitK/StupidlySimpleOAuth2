package net.nikomitk.ssoauth2.pubclient.rfc;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * RFC 9700 – Best Current Practice for OAuth 2.0 Security
 * <p>
 * This client sends state and PKCE on the public code flow.
 * <p>
 * Covered:
 * <ul>
 * <li>§2.1: protecting redirect-based flows, including CSRF protection</li>
 * <li>§2.1.1: authorization code grant</li>
 * <li>RFC 6749 §4.1.2: the {@code state} echo in the authorization response</li>
 * </ul>
 */
class RFC9700Test extends AuthorizationFlowFixture {

    /** RFC 9700 §2.1.1 */
    @Test
    void publicClientUsesTransactionSpecificPkce() {

        final var first = start();
        flow.reset();
        final var second = startConfiguredFlow();
        assertEquals("code", second.get("response_type"));
        assertEquals("S256", second.get("code_challenge_method"));
        assertNotEquals(first.get("code_challenge"), second.get("code_challenge"));
    }

    /** RFC 6749 §4.1.2, RFC 9700 §2.1 */
    @ParameterizedTest
    @ValueSource(strings = {"code=sample", "code=sample&state=unrelated"})
    void codeWithoutTheExpectedStateCannotBeExchanged(final String response) throws Exception {

        final var request = start();
        callback(request.get("redirect_uri"), response);
        reply(TOKEN_RESPONSE);
        assertThrows(RuntimeException.class, flow::requestAccessToken);
        assertEquals(0, server.getRequestCount());
    }

}
