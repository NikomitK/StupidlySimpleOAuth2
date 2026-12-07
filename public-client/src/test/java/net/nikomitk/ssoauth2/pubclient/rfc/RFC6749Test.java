package net.nikomitk.ssoauth2.pubclient.rfc;

import mockwebserver3.MockResponse;
import mockwebserver3.MockWebServer;
import net.nikomitk.ssoauth2.configuration.OAuth2FlowConfiguration;
import net.nikomitk.ssoauth2.dto.OAuth2Endpoint;
import net.nikomitk.ssoauth2.exception.OAuth2FlowInterruptedException;
import net.nikomitk.ssoauth2.exception.StandardValidationException;
import net.nikomitk.ssoauth2.pubclient.userpasswordflow.OAuth2UserPasswordFlow;
import net.nikomitk.ssoauth2.security.PKCE;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

/**
 * RFC 6749 – The OAuth 2.0 Authorization Framework
 * <p>
 * Covered:
 * <ul>
 * <li>§3.1: authorization endpoint</li>
 * <li>§4.1.2.1: authorization error response</li>
 * <li>§4.1.3: access token request</li>
 * <li>§5.1: successful token response</li>
 * <li>§6: refreshing an access token</li>
 * <li>§10.8: request confidentiality</li>
 * </ul>
 */
class RFC6749Test extends AuthorizationFlowFixture {

    /** RFC 6749 §3.1 */
    @Test
    void authorizationRequestRetainsTheEndpointQuery() {

        final var query = start(endpoint("/authorize?tenant=example", server.url("/revoke")
                                                                            .toString()), PKCE.S256);
        assertEquals("example", query.get("tenant"));
        assertEquals("code", query.get("response_type"));
        assertEquals(CLIENT_ID, query.get("client_id"));
    }

    /** RFC 6749 §4.1.3 */
    @Test
    void codeExchangePreservesRedirectUriAndFormDecodesTheCode() throws Exception {

        final var authorization = start();
        final var request = exchangeCode(authorization, TOKEN_RESPONSE);
        assertEquals("/token", request.getTarget());
        assertEquals("POST", request.getMethod());
        assertEquals("application/x-www-form-urlencoded", request.getHeaders()
                                                                 .get("Content-Type")
                                                                 .split(";")[0]);
        final var form = parameters(request.getBody()
                                           .utf8());
        assertEquals("authorization_code", form.get("grant_type"));
        assertEquals("code+1", form.get("code"));
        assertEquals(authorization.get("redirect_uri"), form.get("redirect_uri"));
        assertEquals(CLIENT_ID, form.get("client_id"));
    }

    /**
     * RFC 6749 – §6
     * <p>“The requested scope <strong>MUST NOT</strong> include any scope not originally granted by the resource owner,
     * and if omitted is treated as equal to the scope originally granted by the resource owner.”</p>
     * <p>The original grant contains only {@code read}, so the refresh request may omit {@code scope} or explicitly
     * request {@code read}.</p>
     */
    @Test
    void refreshScopeCannotExceedTheGrantReturnedAtIssuance() throws Exception {

        exchangeCode(start(), TOKEN_RESPONSE);
        reply(TOKEN_RESPONSE);
        flow.refreshAccessToken();
        final var scope = parameters(nextRequest().getBody()
                                                  .utf8()).get("scope");
        assertTrue(scope == null || scope.equals("read"), "Granted read, requested on refresh: " + scope);
    }

    /** RFC 6749 §6 */
    @Test
    void refreshKeepsTheOldTokenUntilTheServerRotatesIt() throws Exception {

        exchangeCode(start(), TOKEN_RESPONSE);
        final String withoutRotation = """
                {"access_token":"sample","token_type":"Bearer","expires_in":3600,"scope":"read"}
                """;
        assertRefreshUses("refresh-one", withoutRotation);
        assertRefreshUses("refresh-one", TOKEN_RESPONSE.replace("refresh-one", "refresh-two"));
        assertRefreshUses("refresh-two", withoutRotation);
    }

    private void assertRefreshUses(final String expectedToken, final String response) throws Exception {

        reply(response);
        flow.refreshAccessToken();
        final var form = parameters(nextRequest().getBody()
                                                 .utf8());
        assertEquals("refresh_token", form.get("grant_type"));
        assertEquals(expectedToken, form.get("refresh_token"));
    }

    /** RFC 6749 §10.8 */
    @Test
    @SuppressWarnings("deprecation")
    void legacyPasswordFlowNeverTransmitsCredentialsOverHttp() throws Exception {

        try (final var cleartext = new MockWebServer()) {
            cleartext.start();
            cleartext.enqueue(new MockResponse.Builder().body(TOKEN_RESPONSE)
                                                        .build());
            try {
                final var metadata = new OAuth2Endpoint(server.url("/")
                                                              .toString(), server.url("/authorize")
                                                                                 .toString(), cleartext.url("/token")
                                                                                                       .toString(), null, null, null, null, null, null, null, null, null, null);
                final var settings = OAuth2FlowConfiguration.builder()
                                                            .endpoint(metadata)
                                                            .clientID(CLIENT_ID)
                                                            .build();
                new OAuth2UserPasswordFlow(settings, "fixture-user", "fixture-password").requestAccessToken();
            } catch (final IllegalArgumentException | UnsupportedOperationException
                    | StandardValidationException rejected) {
                // Refusing the grant or the endpoint before sending credentials both satisfy §10.8.
            }
            assertEquals(0, cleartext.getRequestCount(), "The client sent credentials over HTTP");
        }
    }

    /** RFC 6749 §4.1.2.1 */
    @Test
    void waitingCallerReceivesTheDenialFromTheRedirect() throws Exception {

        final var request = start();
        final var denial = new FutureTask<>(() -> assertThrows(OAuth2FlowInterruptedException.class, flow::requestAccessToken));
        final Thread caller = Thread.ofPlatform()
                                    .daemon()
                                    .start(denial);
        try {
            // Deliver the redirect after requestAccessToken has actually started waiting.
            final long deadline = System.nanoTime() + Duration.ofSeconds(3)
                                                              .toNanos();
            while (caller.getState() != Thread.State.WAITING) {
                if (denial.isDone() || System.nanoTime() - deadline >= 0) {
                    fail("Token request did not wait for the authorization response");
                }
                Thread.sleep(1);
            }
            callback(request.get("redirect_uri"), "state=" + request.get("state") + "&error=access_denied&error_description=Consent+declined");
            assertTrue(denial.get(3, TimeUnit.SECONDS)
                             .getMessage()
                             .contains("Consent declined"));
            assertEquals(0, server.getRequestCount());
        } finally {
            caller.interrupt();
            caller.join(Duration.ofSeconds(3));
        }
    }

}
