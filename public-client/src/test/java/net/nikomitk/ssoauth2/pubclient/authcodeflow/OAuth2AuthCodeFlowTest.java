package net.nikomitk.ssoauth2.pubclient.authcodeflow;

import mockwebserver3.MockResponse;
import mockwebserver3.MockWebServer;
import mockwebserver3.RecordedRequest;
import net.nikomitk.ssoauth2.configuration.OAuth2FlowAdvancedConfiguration;
import net.nikomitk.ssoauth2.dto.OAuth2Endpoint;
import net.nikomitk.ssoauth2.dto.OAuth2ErrorCode;
import net.nikomitk.ssoauth2.exception.OAuth2FlowInterruptedException;
import net.nikomitk.ssoauth2.exception.OAuth2FlowWrongStateException;
import net.nikomitk.ssoauth2.exception.OAuth2RequestException;
import net.nikomitk.ssoauth2.exception.StandardValidationException;
import net.nikomitk.ssoauth2.security.PKCE;
import net.nikomitk.ssoauth2.tokens.OAuth2AccessToken;
import net.nikomitk.ssoauth2.util.CoreUtil;
import net.nikomitk.ssoauth2.util.UrlUtils;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.net.URI;
import java.net.URLDecoder;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Map;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class OAuth2AuthCodeFlowTest {

    private MockWebServer server;
    private OAuth2AuthCodeFlow flow;

    @BeforeEach
    @SuppressWarnings("deprecation") // allowPlainHttp is discouraged for users, but needed for the plain HTTP mock server
    void setUp() throws IOException {

        server = new MockWebServer();
        server.start();

        final OAuth2Endpoint endpoint = new OAuth2Endpoint("https://issuer.example", server.url("/authorize")
                                                                                           .toString(), server.url("/token")
                                                                                                              .toString(), null, server.url("/revoke")
                                                                                                                                       .toString(), null, null, null, null, null, null, null, null);
        final AuthCodeFlowConfiguration config = AuthCodeFlowConfiguration.builder()
                                                                          .endpoint(endpoint)
                                                                          .clientID("test-client")
                                                                          .scope("openid profile")
                                                                          .pkce(PKCE.S256)
                                                                          // the mock server speaks plain HTTP, so the flow has to opt in explicitly
                                                                          .advancedConfiguration(OAuth2FlowAdvancedConfiguration.builder()
                                                                                                                                .allowPlainHttp(true)
                                                                                                                                .build())
                                                                          .build();
        flow = new OAuth2AuthCodeFlow(config);
    }

    @AfterEach
    void tearDown() {

        if (flow != null) {
            flow.reset();
        }
        server.close();
    }

    @Test
    void endpointConstructorBuildsAFlowWithDefaultSettings() {

        final OAuth2Endpoint endpoint = new OAuth2Endpoint("https://issuer.example", server.url("/authorize")
                                                                                           .toString(), server.url("/token")
                                                                                                              .toString(), null, null, null, null, null, null, null, null, null, null);
        final OAuth2AuthCodeFlow endpointFlow = new OAuth2AuthCodeFlow(endpoint, "other-client", "openid", PKCE.S256);
        try {
            endpointFlow.startFlow();

            assertTrue(endpointFlow.getAuthUri()
                                   .contains("client_id=other-client"));
        } finally {
            endpointFlow.reset();
        }
    }

    @Test
    void wellKnownConstructorRejectsPlainHttpWithoutSendingARequest() {

        final String url = server.url("/.well-known/openid-configuration")
                                 .toString();

        assertThrows(StandardValidationException.class, () -> new OAuth2AuthCodeFlow(url, "client", "openid", PKCE.S256));
        assertEquals(0, server.getRequestCount());
    }

    private HttpResponse<String> sendRedirectCallback(final String redirectUri, final String query) throws Exception {

        final URI uri = URI.create(redirectUri + (query != null ? "?" + query : ""));
        return CoreUtil.defaultHttpClient()
                       .send(HttpRequest.newBuilder(uri)
                                        .GET()
                                        .build(), HttpResponse.BodyHandlers.ofString());
    }

    private Map<String, String> parseFormBody(final String body) {

        return Arrays.stream(body.split("&"))
                     .map(pair -> pair.split("=", 2))
                     .collect(Collectors.toMap(parts -> parts[0], parts -> parts.length > 1 ? parts[1] : ""));
    }

    @Test
    void operationsInInitialStateThrowWrongStateException() {

        assertThrows(OAuth2FlowWrongStateException.class, () -> flow.getAuthUri());
        assertThrows(OAuth2FlowWrongStateException.class, () -> flow.getAccessToken());
        assertThrows(OAuth2FlowWrongStateException.class, () -> flow.requestAccessToken());
        assertThrows(OAuth2FlowWrongStateException.class, () -> flow.refreshAccessToken());
        assertTrue(flow.revokeTokens()); // This methods behaviour is an exceptino, explained in its javadoc.
    }

    @Test
    void startFlowBuildsAuthorizationUrlWithPkceAndState() {

        flow.startFlow();

        final String authUri = flow.getAuthUri();
        final String rawQuery = URI.create(authUri)
                                   .getRawQuery();

        assertTrue(authUri.startsWith(server.url("/authorize")
                                            .toString() + "?"));
        assertEquals("code", UrlUtils.getQueryParameter(rawQuery, "response_type"));
        assertEquals("test-client", UrlUtils.getQueryParameter(rawQuery, "client_id"));
        assertEquals("openid profile", UrlUtils.getQueryParameter(rawQuery, "scope"));
        assertEquals("S256", UrlUtils.getQueryParameter(rawQuery, "code_challenge_method"));
        assertNotNull(UrlUtils.getQueryParameter(rawQuery, "state"));
        assertNotNull(UrlUtils.getQueryParameter(rawQuery, "code_challenge"));
        assertTrue(UrlUtils.getQueryParameter(rawQuery, "redirect_uri")
                           .matches("http://127\\.0\\.0\\.1:\\d+/oauth2/redirect"));
    }

    @Test
    void startFlowThrowsWhenAlreadyStartedUntilReset() {

        flow.startFlow();

        assertThrows(OAuth2FlowWrongStateException.class, () -> flow.startFlow());

        flow.reset();
        flow.startFlow();
        assertNotNull(flow.getAuthUri());
    }

    @Test
    void redirectCallbackRejectsMismatchedStateAndStaysInAwaitingAuthCode() throws Exception {

        flow.startFlow();
        final String rawQuery = URI.create(flow.getAuthUri())
                                   .getRawQuery();
        final String redirectUri = UrlUtils.getQueryParameter(rawQuery, "redirect_uri");

        final HttpResponse<String> badResponse = sendRedirectCallback(redirectUri, "code=abc&state=wrong-state");

        assertEquals(400, badResponse.statusCode());
        // still awaiting valid callback
        assertNotNull(flow.getAuthUri());
    }

    @Test
    void redirectCallbackOnADifferentPathIsRejectedAndStaysInAwaitingAuthCode() throws Exception {

        flow.startFlow();
        final String rawQuery = URI.create(flow.getAuthUri())
                                   .getRawQuery();
        final String redirectUri = UrlUtils.getQueryParameter(rawQuery, "redirect_uri");
        final String state = UrlUtils.getQueryParameter(rawQuery, "state");

        final HttpResponse<String> response = sendRedirectCallback(redirectUri + "/other", "code=auth-code-123&state=" + state);

        assertNotEquals(200, response.statusCode());
        assertNotNull(flow.getAuthUri());
        assertEquals(0, server.getRequestCount());
    }

    @Test
    void revokeTokensIdentifiesThePublicClientWithItsClientId() throws Exception {

        flow.startFlow();
        final String rawQuery = URI.create(flow.getAuthUri())
                                   .getRawQuery();
        final String redirectUri = UrlUtils.getQueryParameter(rawQuery, "redirect_uri");
        final String state = UrlUtils.getQueryParameter(rawQuery, "state");
        sendRedirectCallback(redirectUri, "code=auth-code-123&state=" + state);
        server.enqueue(new MockResponse.Builder().body("""
                {"access_token": "only-access", "token_type": "Bearer", "expires_in": 3600}
                """)
                                                 .build());
        flow.requestAccessToken();
        server.takeRequest(); // consume token request

        server.enqueue(new MockResponse.Builder().code(200)
                                                 .build());
        assertTrue(flow.revokeTokens());

        final Map<String, String> form = parseFormBody(server.takeRequest()
                                                             .getBody()
                                                             .utf8());
        assertEquals("test-client", form.get("client_id"));
    }

    @Test
    void redirectCallbackWithMissingCodeResetsToInitialAndInterruptsWaitingCaller() throws Exception {

        flow.startFlow();
        final String rawQuery = URI.create(flow.getAuthUri())
                                   .getRawQuery();
        final String redirectUri = UrlUtils.getQueryParameter(rawQuery, "redirect_uri");
        final String state = UrlUtils.getQueryParameter(rawQuery, "state");

        Thread.ofVirtual()
              .start(() -> {
                  try {
                      sendRedirectCallback(redirectUri, "error=access_denied&state=" + state);
                  } catch (final Exception ignored) {
                  }
              });

        assertThrows(OAuth2FlowInterruptedException.class, () -> flow.requestAccessToken());
        assertThrows(OAuth2FlowWrongStateException.class, () -> flow.getAuthUri());
    }

    @Test
    void redirectCallbackRejectsNonGetMethodWithoutAbortingFlow() throws Exception {

        flow.startFlow();
        final String rawQuery = URI.create(flow.getAuthUri())
                                   .getRawQuery();
        final String redirectUri = UrlUtils.getQueryParameter(rawQuery, "redirect_uri");
        final String state = UrlUtils.getQueryParameter(rawQuery, "state");

        final HttpResponse<String> postResponse = CoreUtil.defaultHttpClient()
                                                          .send(HttpRequest.newBuilder(URI.create(redirectUri + "?state=" + state))
                                                                           .POST(HttpRequest.BodyPublishers.noBody())
                                                                           .build(), HttpResponse.BodyHandlers.ofString());

        assertEquals(405, postResponse.statusCode());
        // Flow must still be in AwaitingAuthCode so the real GET redirect can succeed
        assertNotNull(flow.getAuthUri());
    }

    @Test
    void fullAuthCodeFlowWithRefreshTokenAndRefresh() throws Exception {

        flow.startFlow();
        final String rawQuery = URI.create(flow.getAuthUri())
                                   .getRawQuery();
        final String redirectUri = UrlUtils.getQueryParameter(rawQuery, "redirect_uri");
        final String state = UrlUtils.getQueryParameter(rawQuery, "state");
        final String expectedChallenge = UrlUtils.getQueryParameter(rawQuery, "code_challenge");

        final HttpResponse<String> callbackResponse = sendRedirectCallback(redirectUri, "code=auth-code-123&state=" + state);
        assertEquals(200, callbackResponse.statusCode());

        server.enqueue(new MockResponse.Builder().body("""
                {
                  "access_token": "access-1",
                  "token_type": "Bearer",
                  "expires_in": 3600,
                  "refresh_token": "refresh-1"
                }
                """)
                                                 .build());

        flow.requestAccessToken();

        final OAuth2AccessToken token1 = flow.getAccessToken();
        assertEquals("access-1", token1.value());

        final RecordedRequest tokenRequest = server.takeRequest();
        final Map<String, String> tokenForm = parseFormBody(tokenRequest.getBody()
                                                                        .utf8());
        assertEquals(redirectUri, URLDecoder.decode(tokenForm.get("redirect_uri"), StandardCharsets.UTF_8));
        assertEquals("authorization_code", tokenForm.get("grant_type"));
        assertEquals("auth-code-123", tokenForm.get("code"));
        assertEquals("test-client", tokenForm.get("client_id"));
        assertEquals(expectedChallenge, PKCE.S256.generateCodeChallenge(tokenForm.get("code_verifier")));

        // Refresh without new refresh_token in response preserves existing refresh_token
        server.enqueue(new MockResponse.Builder().body("""
                {
                  "access_token": "access-2",
                  "token_type": "Bearer",
                  "expires_in": 3600
                }
                """)
                                                 .build());

        flow.refreshAccessToken();
        assertEquals("access-2", flow.getAccessToken()
                                     .value());

        final RecordedRequest refreshRequest1 = server.takeRequest();
        final Map<String, String> refreshForm1 = parseFormBody(refreshRequest1.getBody()
                                                                              .utf8());
        assertEquals("refresh_token", refreshForm1.get("grant_type"));
        assertEquals("refresh-1", refreshForm1.get("refresh_token"));

        // Second refresh still uses preserved "refresh-1"
        server.enqueue(new MockResponse.Builder().body("""
                {
                  "access_token": "access-3",
                  "token_type": "Bearer",
                  "expires_in": 3600,
                  "refresh_token": "refresh-2"
                }
                """)
                                                 .build());

        flow.refreshAccessToken();
        assertEquals("access-3", flow.getAccessToken()
                                     .value());
    }

    @Test
    void authCodeFlowWithoutRefreshTokenTransitionsToAccessTokenPresent() throws Exception {

        flow.startFlow();
        final String rawQuery = URI.create(flow.getAuthUri())
                                   .getRawQuery();
        final String redirectUri = UrlUtils.getQueryParameter(rawQuery, "redirect_uri");
        final String state = UrlUtils.getQueryParameter(rawQuery, "state");

        sendRedirectCallback(redirectUri, "code=auth-code-123&state=" + state);

        server.enqueue(new MockResponse.Builder().body("""
                {
                  "access_token": "only-access",
                  "token_type": "Bearer",
                  "expires_in": 3600
                }
                """)
                                                 .build());

        flow.requestAccessToken();

        assertEquals("only-access", flow.getAccessToken()
                                        .value());
        assertThrows(OAuth2FlowWrongStateException.class, () -> flow.refreshAccessToken());

        server.takeRequest(); // consume token request
        server.enqueue(new MockResponse.Builder().code(200)
                                                 .build());
        assertTrue(flow.revokeTokens());
        final RecordedRequest revokeRequest = server.takeRequest();
        assertEquals("/revoke", revokeRequest.getTarget());
        assertEquals(Map.of("token", "only-access", "token_type_hint", "access_token", "client_id", "test-client"), parseFormBody(revokeRequest.getBody()
                                                                                                                                               .utf8()));
    }

    @Test
    void revokeTokensInRefreshTokenPresentState() throws Exception {

        flow.startFlow();
        final String rawQuery = URI.create(flow.getAuthUri())
                                   .getRawQuery();
        final String redirectUri = UrlUtils.getQueryParameter(rawQuery, "redirect_uri");
        final String state = UrlUtils.getQueryParameter(rawQuery, "state");

        sendRedirectCallback(redirectUri, "code=auth-code-123&state=" + state);

        server.enqueue(new MockResponse.Builder().body("""
                {
                  "access_token": "access-1",
                  "token_type": "Bearer",
                  "expires_in": 3600,
                  "refresh_token": "refresh-1"
                }
                """)
                                                 .build());

        flow.requestAccessToken();
        server.takeRequest(); // consume token request

        server.enqueue(new MockResponse.Builder().code(200)
                                                 .build());
        server.enqueue(new MockResponse.Builder().code(200)
                                                 .build());
        assertTrue(flow.revokeTokens());

        final RecordedRequest revokeRefreshRequest = server.takeRequest();
        assertEquals("POST", revokeRefreshRequest.getMethod());
        assertEquals("/revoke", revokeRefreshRequest.getTarget());
        assertEquals(Map.of("token", "refresh-1", "token_type_hint", "refresh_token", "client_id", "test-client"), parseFormBody(revokeRefreshRequest.getBody()
                                                                                                                                                     .utf8()));

        final RecordedRequest revokeAccessRequest = server.takeRequest();
        assertEquals("POST", revokeAccessRequest.getMethod());
        assertEquals("/revoke", revokeAccessRequest.getTarget());
        assertEquals(Map.of("token", "access-1", "token_type_hint", "access_token", "client_id", "test-client"), parseFormBody(revokeAccessRequest.getBody()
                                                                                                                                                  .utf8()));

        server.enqueue(new MockResponse.Builder().code(200)
                                                 .build());
        server.enqueue(new MockResponse.Builder().code(503)
                                                 .body("{\"error\":\"unsupported_token_type\"}")
                                                 .build());
        final OAuth2RequestException exception = assertThrows(OAuth2RequestException.class, () -> flow.revokeTokens());
        assertEquals(503, exception.getStatusCode());
        assertNotNull(exception.getErrorResponse());
        assertEquals(OAuth2ErrorCode.UNSUPPORTED_TOKEN_TYPE, exception.getErrorResponse()
                                                                      .error());
    }

    @Test
    void requestAccessTokenResetsToInitialOnTokenEndpointError() throws Exception {

        flow.startFlow();
        final String rawQuery = URI.create(flow.getAuthUri())
                                   .getRawQuery();
        final String redirectUri = UrlUtils.getQueryParameter(rawQuery, "redirect_uri");
        final String state = UrlUtils.getQueryParameter(rawQuery, "state");

        sendRedirectCallback(redirectUri, "code=bad-code&state=" + state);

        server.enqueue(new MockResponse.Builder().code(400)
                                                 .body("{\"error\":\"invalid_grant\"}")
                                                 .build());

        assertThrows(OAuth2RequestException.class, () -> flow.requestAccessToken());
        // Should be back in Initial state so startFlow() is allowed again
        flow.startFlow();
        assertNotNull(flow.getAuthUri());
    }

    @Test
    void refreshAccessTokenResetsToInitialOnTokenEndpointError() throws Exception {

        flow.startFlow();
        final String rawQuery = URI.create(flow.getAuthUri())
                                   .getRawQuery();
        final String redirectUri = UrlUtils.getQueryParameter(rawQuery, "redirect_uri");
        final String state = UrlUtils.getQueryParameter(rawQuery, "state");

        sendRedirectCallback(redirectUri, "code=auth-code-123&state=" + state);
        server.enqueue(new MockResponse.Builder().body("""
                {
                  "access_token": "access-1",
                  "token_type": "Bearer",
                  "expires_in": 3600,
                  "refresh_token": "refresh-1"
                }
                """)
                                                 .build());
        flow.requestAccessToken();

        server.enqueue(new MockResponse.Builder().code(400)
                                                 .body("{\"error\":\"invalid_grant\"}")
                                                 .build());

        assertThrows(OAuth2RequestException.class, () -> flow.refreshAccessToken());
        assertThrows(OAuth2FlowWrongStateException.class, () -> flow.getAccessToken());
        flow.startFlow();
        assertNotNull(flow.getAuthUri());
    }

}
