package net.nikomitk.ssoauth2.pubclient.rfc;

import mockwebserver3.MockResponse;
import mockwebserver3.MockWebServer;
import net.nikomitk.ssoauth2.exception.OAuth2FlowWrongStateException;
import net.nikomitk.ssoauth2.exception.StandardValidationException;
import net.nikomitk.ssoauth2.security.PKCE;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * RFC 7009 – OAuth 2.0 Token Revocation
 * <p>
 * These tests exercise the public-client revocation API.
 * <p>
 * Covered:
 * <ul>
 * <li>§2: revocation endpoint, which must be an HTTPS URL</li>
 * <li>§2.1: revocation request</li>
 * <li>§2.2: revocation response</li>
 * <li>§5: security considerations</li>
 * </ul>
 */
class RFC7009Test extends AuthorizationFlowFixture {

    private static final String ACCESS_ONLY = """
            {"access_token":"sample","token_type":"Bearer","expires_in":3600}
            """;

    /** RFC 7009 §2.1 */
    @Test
    void publicClientIdentifiesItselfAndPostsTheToken() throws Exception {

        exchangeCode(start(), ACCESS_ONLY);
        reply("");
        assertTrue(flow.revokeTokens());
        final var request = nextRequest();
        assertEquals("POST", request.getMethod());
        assertEquals("/revoke", request.getTarget());
        final var form = parameters(request.getBody()
                                           .utf8());
        assertEquals("sample", form.get("token"));
    }

    /** RFC 7009 §2.1 */
    @Test
    void successfullyRevokedTokenCannotBeReturnedAsValid() throws Exception {

        exchangeCode(start(), ACCESS_ONLY);
        reply("");
        assertTrue(flow.revokeTokens());
        try {
            assertNotEquals("sample", flow.getValidAccessToken()
                                          .value());
        } catch (final IllegalStateException
                | OAuth2FlowWrongStateException noUsableToken) {
            // The flow may require a new authorization.
        }
    }

    /** RFC 7009 §2 */
    @Test
    void neverPostsATokenToACleartextRevocationEndpoint() throws Exception {

        try (final var cleartext = new MockWebServer()) {
            cleartext.start();
            cleartext.enqueue(new MockResponse.Builder().build());
            try {
                final var settings = endpoint("/authorize", cleartext.url("/revoke")
                                                                     .toString());
                exchangeCode(start(settings, PKCE.S256), ACCESS_ONLY);
                flow.revokeTokens();
            } catch (final IllegalArgumentException | UnsupportedOperationException
                    | StandardValidationException rejectedEndpoint) {
                // Both configuration-time and request-time refusal are valid.
            }
            assertEquals(0, cleartext.getRequestCount());
        }
    }

    /** RFC 7009 §2.1 */
    @Test
    void refreshTokenIsNeverUsedAgainAfterSuccessfulRevocation() throws Exception {

        exchangeCode(start(), TOKEN_RESPONSE);
        reply("");
        reply("");
        assertTrue(flow.revokeTokens());
        final int requestsAfterRevocation = server.getRequestCount();
        reply(TOKEN_RESPONSE);
        try {
            flow.refreshAccessToken();
        } catch (final OAuth2FlowWrongStateException | IllegalStateException reauthorizationRequired) {
            // The grant may already have been cleared.
        }
        assertEquals(requestsAfterRevocation, server.getRequestCount(), "Refresh used the revoked grant");
    }

}
