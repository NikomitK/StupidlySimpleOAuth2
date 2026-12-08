package net.nikomitk.ssoauth2.flows;

import mockwebserver3.Dispatcher;
import mockwebserver3.MockResponse;
import mockwebserver3.MockWebServer;
import mockwebserver3.RecordedRequest;
import net.nikomitk.ssoauth2.configuration.OAuth2FlowConfiguration;
import net.nikomitk.ssoauth2.dto.OAuth2Endpoint;
import net.nikomitk.ssoauth2.dto.OAuth2ErrorCode;
import net.nikomitk.ssoauth2.exception.OAuth2FlowWrongStateException;
import net.nikomitk.ssoauth2.exception.OAuth2RequestException;
import net.nikomitk.ssoauth2.flows.types.OAuth2Flow;
import net.nikomitk.ssoauth2.states.AuthorizedState;
import net.nikomitk.ssoauth2.states.OAuth2FlowState;
import net.nikomitk.ssoauth2.states.RefreshableState;
import net.nikomitk.ssoauth2.tokens.OAuth2AccessToken;
import net.nikomitk.ssoauth2.tokens.OAuth2RefreshToken;
import org.jetbrains.annotations.NotNull;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.time.Instant;
import java.util.Arrays;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class OAuth2FlowBaseTest {

    private MockWebServer server;

    @BeforeEach
    void startServer() throws IOException {

        server = new MockWebServer();
        server.start();
    }

    @AfterEach
    void stopServer() {

        server.close();
    }

    private record TestAuthorizedState(OAuth2AccessToken accessToken) implements AuthorizedState {

        @Override
        public @NotNull OAuth2AccessToken getAccessToken() {

            return accessToken;
        }

        @Override
        public @NotNull Set<Class<? extends OAuth2FlowState>> getPossibleNextStates() {

            return Set.of();
        }

    }

    private record TestRefreshableState(OAuth2AccessToken accessToken,
            OAuth2RefreshToken refreshToken) implements RefreshableState {

        @Override
        public String grantedScope() {

            return null;
        }

        @Override
        public @NotNull OAuth2AccessToken getAccessToken() {

            return accessToken;
        }

        @Override
        public @NotNull Set<Class<? extends OAuth2FlowState>> getPossibleNextStates() {

            return Set.of();
        }

    }

    private static class TestFlow extends OAuth2FlowBase {

        TestFlow(final OAuth2FlowState initialState, final OAuth2FlowConfiguration configuration) {

            super(new Object(), initialState, configuration);
        }

        TestFlow(final OAuth2FlowConfiguration configuration) {

            super(new Object(), configuration);
        }

        @Override
        public @NotNull OAuth2Flow startFlow() {

            return this;
        }

        @Override
        public @NotNull OAuth2Flow requestAccessToken() {

            return this;
        }

        @Override
        public @NotNull OAuth2Flow refreshAccessToken() {

            return this;
        }

        @Override
        public @NotNull OAuth2AccessToken getAccessToken() {

            if (getState() instanceof final AuthorizedState authorizedState) {
                return authorizedState.getAccessToken();
            }
            throw new OAuth2FlowWrongStateException();
        }

    }

    private OAuth2FlowConfiguration createConfiguration(final String revocationEndpoint) {

        final OAuth2Endpoint endpoint = new OAuth2Endpoint("https://issuer.example", server.url("/authorize")
                                                                                           .toString(), server.url("/token")
                                                                                                              .toString(), null, revocationEndpoint, null, null, null, null, null, null, null, null);
        return OAuth2FlowConfiguration.builder()
                                      .endpoint(endpoint)
                                      .clientID("test-client")
                                      .build();
    }

    private Map<String, String> parseFormBody(final String body) {

        return Arrays.stream(body.split("&"))
                     .map(pair -> pair.split("=", 2))
                     .collect(Collectors.toMap(parts -> parts[0], parts -> parts.length > 1 ? parts[1] : ""));
    }

    @Test
    void revokeTokensReturnsTrueWithoutSendingRequestWhenNotAuthorized() {

        final TestFlow flow = new TestFlow(createConfiguration(server.url("/revoke")
                                                                     .toString()));

        assertTrue(flow.revokeTokens());
        assertEquals(0, server.getRequestCount());
    }

    @Test
    void revokeTokensThrowsUnsupportedOperationExceptionWhenRevocationEndpointIsNullInAuthorizedState() {

        final OAuth2AccessToken accessToken = new OAuth2AccessToken("access-123", Instant.now()
                                                                                         .plusSeconds(3600));
        final TestFlow flow = new TestFlow(new TestAuthorizedState(accessToken), createConfiguration(null));

        assertThrows(UnsupportedOperationException.class, flow::revokeTokens);
    }

    @Test
    void revokeTokensThrowsUnsupportedOperationExceptionWhenRevocationEndpointIsNullInRefreshableState() {

        final OAuth2AccessToken accessToken = new OAuth2AccessToken("access-123", Instant.now()
                                                                                         .plusSeconds(3600));
        final TestFlow flow = new TestFlow(new TestRefreshableState(accessToken, new OAuth2RefreshToken("refresh-123")), createConfiguration(null));

        assertThrows(UnsupportedOperationException.class, flow::revokeTokens);
    }

    @Test
    void revokeTokensInAuthorizedStateSendsPostRequestForAccessTokenAndReturnsTrue() throws InterruptedException {

        server.enqueue(new MockResponse.Builder().code(200)
                                                 .build());
        final OAuth2AccessToken accessToken = new OAuth2AccessToken("access-123", Instant.now()
                                                                                         .plusSeconds(3600));
        final TestFlow flow = new TestFlow(new TestAuthorizedState(accessToken), createConfiguration(server.url("/revoke")
                                                                                                           .toString()));

        assertTrue(flow.revokeTokens());
        assertEquals(1, server.getRequestCount());

        final RecordedRequest request = server.takeRequest();
        assertEquals("POST", request.getMethod());
        assertEquals("/revoke", request.getTarget());
        assertEquals("application/x-www-form-urlencoded", request.getHeaders()
                                                                 .get("Content-Type"));
        final Map<String, String> form = parseFormBody(request.getBody()
                                                              .utf8());
        assertEquals(Map.of("token", "access-123", "token_type_hint", "access_token", "client_id", "test-client"), form);
    }

    @Test
    void revokeTokensOmitsTokenTypeHintWhenTokenHasNone() throws InterruptedException {

        server.enqueue(new MockResponse.Builder().code(200)
                                                 .build());
        final OAuth2AccessToken accessToken = new OAuth2AccessToken("access-123", Instant.now()
                                                                                         .plusSeconds(3600)) {

            @Override
            public Optional<String> tokenTypeHint() {

                return Optional.empty();
            }

        };
        final TestFlow flow = new TestFlow(new TestAuthorizedState(accessToken), createConfiguration(server.url("/revoke")
                                                                                                           .toString()));

        assertTrue(flow.revokeTokens());

        final RecordedRequest request = server.takeRequest();
        assertEquals(Map.of("token", "access-123", "client_id", "test-client"), parseFormBody(request.getBody()
                                                                                                     .utf8()));
    }

    @Test
    void revokeTokensInRefreshableStateRevokesRefreshAndAccessTokensAndReturnsTrue() throws InterruptedException {

        server.enqueue(new MockResponse.Builder().code(200)
                                                 .build());
        server.enqueue(new MockResponse.Builder().code(200)
                                                 .build());
        final OAuth2AccessToken accessToken = new OAuth2AccessToken("access-123", Instant.now()
                                                                                         .plusSeconds(3600));
        final TestFlow flow = new TestFlow(new TestRefreshableState(accessToken, new OAuth2RefreshToken("refresh-123")), createConfiguration(server.url("/revoke")
                                                                                                                                                   .toString()));

        assertTrue(flow.revokeTokens());
        assertEquals(2, server.getRequestCount());

        final RecordedRequest refreshRequest = server.takeRequest();
        assertEquals("POST", refreshRequest.getMethod());
        assertEquals("/revoke", refreshRequest.getTarget());
        assertEquals("application/x-www-form-urlencoded", refreshRequest.getHeaders()
                                                                        .get("Content-Type"));
        assertEquals(Map.of("token", "refresh-123", "token_type_hint", "refresh_token", "client_id", "test-client"), parseFormBody(refreshRequest.getBody()
                                                                                                                                                 .utf8()));

        final RecordedRequest accessRequest = server.takeRequest();
        assertEquals("POST", accessRequest.getMethod());
        assertEquals("/revoke", accessRequest.getTarget());
        assertEquals("application/x-www-form-urlencoded", accessRequest.getHeaders()
                                                                       .get("Content-Type"));
        assertEquals(Map.of("token", "access-123", "token_type_hint", "access_token", "client_id", "test-client"), parseFormBody(accessRequest.getBody()
                                                                                                                                              .utf8()));
    }

    @Test
    void revokeTokensThrowsOAuth2RequestExceptionWithParsedErrorOn503UnsupportedTokenType() {

        server.enqueue(new MockResponse.Builder().code(503)
                                                 .body("""
                                                         {
                                                           "error": "unsupported_token_type",
                                                           "error_description": "Revocation of access tokens is not supported"
                                                         }
                                                         """)
                                                 .build());
        final OAuth2AccessToken accessToken = new OAuth2AccessToken("access-123", Instant.now()
                                                                                         .plusSeconds(3600));
        final TestFlow flow = new TestFlow(new TestAuthorizedState(accessToken), createConfiguration(server.url("/revoke")
                                                                                                           .toString()));

        final OAuth2RequestException exception = assertThrows(OAuth2RequestException.class, flow::revokeTokens);
        assertEquals(503, exception.getStatusCode());
        assertNotNull(exception.getErrorResponse());
        assertEquals(OAuth2ErrorCode.UNSUPPORTED_TOKEN_TYPE, exception.getErrorResponse()
                                                                      .error());
        assertEquals("Revocation of access tokens is not supported", exception.getErrorResponse()
                                                                              .errorDescription());
    }

    @Test
    void revokeTokensThrowsOAuth2RequestExceptionWithParsedErrorOnErrorResponse() {

        server.enqueue(new MockResponse.Builder().code(400)
                                                 .body("{\"error\":\"invalid_request\"}")
                                                 .build());
        final OAuth2AccessToken accessToken = new OAuth2AccessToken("access-123", Instant.now()
                                                                                         .plusSeconds(3600));
        final TestFlow flow = new TestFlow(new TestRefreshableState(accessToken, new OAuth2RefreshToken("refresh-123")), createConfiguration(server.url("/revoke")
                                                                                                                                                   .toString()));

        final OAuth2RequestException exception = assertThrows(OAuth2RequestException.class, flow::revokeTokens);
        assertEquals(400, exception.getStatusCode());
        assertNotNull(exception.getErrorResponse());
        assertEquals(OAuth2ErrorCode.INVALID_REQUEST, exception.getErrorResponse()
                                                               .error());
    }

    @Test
    void revokeTokensReturnsFalseOnIoException() {

        final OAuth2AccessToken accessToken = new OAuth2AccessToken("access-123", Instant.now()
                                                                                         .plusSeconds(3600));
        final TestFlow flow = new TestFlow(new TestAuthorizedState(accessToken), createConfiguration(server.url("/revoke")
                                                                                                           .toString()));
        server.close();

        assertFalse(flow.revokeTokens());
    }

    @Test
    void revokeTokensInRefreshableStateReturnsFalseWhenAccessTokenRevocationFailsWithIoException() {

        server.setDispatcher(new Dispatcher() {

            @Override
            public @NotNull MockResponse dispatch(final @NotNull RecordedRequest request) {

                if (request.getBody()
                           .utf8()
                           .contains("token_type_hint=refresh_token")) {
                    return new MockResponse.Builder().code(200)
                                                     .build();
                }
                server.close();
                return new MockResponse.Builder().code(200)
                                                 .build();
            }

        });
        final OAuth2AccessToken accessToken = new OAuth2AccessToken("access-123", Instant.now()
                                                                                         .plusSeconds(3600));
        final TestFlow flow = new TestFlow(new TestRefreshableState(accessToken, new OAuth2RefreshToken("refresh-123")), createConfiguration(server.url("/revoke")
                                                                                                                                                   .toString()));

        assertFalse(flow.revokeTokens());
    }

    @Test
    void revokeTokensRestoresInterruptFlagAndReturnsFalseOnInterruptedException() {

        server.enqueue(new MockResponse.Builder().code(200)
                                                 .build());
        final OAuth2AccessToken accessToken = new OAuth2AccessToken("access-123", Instant.now()
                                                                                         .plusSeconds(3600));
        final TestFlow flow = new TestFlow(new TestRefreshableState(accessToken, new OAuth2RefreshToken("refresh-123")), createConfiguration(server.url("/revoke")
                                                                                                                                                   .toString()));

        Thread.currentThread()
              .interrupt();
        try {
            assertFalse(flow.revokeTokens());
            assertTrue(Thread.currentThread()
                             .isInterrupted());
        } finally {
            Thread.interrupted();
        }
    }

}
