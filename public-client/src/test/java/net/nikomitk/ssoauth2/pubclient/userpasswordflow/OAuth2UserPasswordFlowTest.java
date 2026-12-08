package net.nikomitk.ssoauth2.pubclient.userpasswordflow;

import mockwebserver3.MockResponse;
import mockwebserver3.MockWebServer;
import mockwebserver3.RecordedRequest;
import net.nikomitk.ssoauth2.configuration.OAuth2FlowAdvancedConfiguration;
import net.nikomitk.ssoauth2.configuration.OAuth2FlowConfiguration;
import net.nikomitk.ssoauth2.dto.OAuth2Endpoint;
import net.nikomitk.ssoauth2.exception.OAuth2FlowInterruptedException;
import net.nikomitk.ssoauth2.exception.OAuth2FlowWrongStateException;
import net.nikomitk.ssoauth2.exception.OAuth2RequestException;
import net.nikomitk.ssoauth2.exception.StandardValidationException;
import net.nikomitk.ssoauth2.tokens.OAuth2AccessToken;
import net.nikomitk.ssoauth2.util.CoreUtil;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.util.Arrays;
import java.util.Set;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

@SuppressWarnings("deprecation")
class OAuth2UserPasswordFlowTest {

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

    private static OAuth2FlowAdvancedConfiguration plainHttp() {

        return OAuth2FlowAdvancedConfiguration.builder()
                                              .allowPlainHttp(true)
                                              .build();
    }

    private void enqueueWellKnown() {

        final String wellKnownJson = """
                {
                  "issuer": "%s",
                  "authorization_endpoint": "%s",
                  "token_endpoint": "%s"
                }
                """.formatted(server.url(""), server.url("/authorize"), server.url("/token"));
        server.enqueue(new MockResponse.Builder().body(wellKnownJson)
                                                 .build());
    }

    private OAuth2UserPasswordFlow createFlow(final String scope) throws InterruptedException {

        enqueueWellKnown();
        final OAuth2Endpoint endpoint = CoreUtil.queryWellKnownEndpoint(server.url("/.well-known/openid-configuration")
                                                                              .toString(), plainHttp());
        server.takeRequest(); // consume well-known request
        // The mock server speaks plain HTTP, so these flows have to opt in explicitly.
        return new OAuth2UserPasswordFlow(OAuth2FlowConfiguration.builder()
                                                                 .endpoint(endpoint)
                                                                 .clientID("my-client")
                                                                 .scope(scope)
                                                                 .advancedConfiguration(plainHttp())
                                                                 .build(), "alice", "secret123");
    }

    @Test
    void startFlowRejectsAPlainHttpTokenEndpointByDefault() throws InterruptedException {

        enqueueWellKnown();
        final OAuth2Endpoint endpoint = CoreUtil.queryWellKnownEndpoint(server.url("/.well-known/openid-configuration")
                                                                              .toString(), plainHttp());
        server.takeRequest(); // consume well-known request

        final OAuth2UserPasswordFlow flow = new OAuth2UserPasswordFlow(endpoint, "my-client", "alice", "secret123", "openid");

        final int requestsBefore = server.getRequestCount();

        assertThrows(StandardValidationException.class, flow::startFlow);
        assertEquals(requestsBefore, server.getRequestCount());
    }

    @Test
    void operationsBeforeStartFlowThrowWrongStateException() throws InterruptedException {

        final OAuth2UserPasswordFlow flow = createFlow("openid");

        assertThrows(OAuth2FlowWrongStateException.class, flow::getAccessToken);
    }

    @Test
    void getAccessTokenBeforeRequestAccessTokenThrowsWrongStateException() throws InterruptedException {

        final OAuth2UserPasswordFlow flow = createFlow("openid").startFlow();

        assertThrows(OAuth2FlowWrongStateException.class, flow::getAccessToken);
    }

    @Test
    void constructorRejectsNullRequiredArguments() throws InterruptedException {

        enqueueWellKnown();
        final OAuth2Endpoint endpoint = CoreUtil.queryWellKnownEndpoint(server.url("/.well-known/openid-configuration")
                                                                              .toString(), plainHttp());

        assertThrows(NullPointerException.class, () -> new OAuth2UserPasswordFlow((String) null, "my-client", "alice", "secret123", "openid"));
        assertThrows(NullPointerException.class, () -> new OAuth2UserPasswordFlow((OAuth2Endpoint) null, "my-client", "alice", "secret123", "openid"));
        assertThrows(NullPointerException.class, () -> new OAuth2UserPasswordFlow(endpoint, null, "alice", "secret123", "openid"));
        assertThrows(NullPointerException.class, () -> new OAuth2UserPasswordFlow(endpoint, "my-client", null, "secret123", "openid"));
        assertThrows(NullPointerException.class, () -> new OAuth2UserPasswordFlow(endpoint, "my-client", "alice", null, "openid"));
    }

    @Test
    void wellKnownConstructorRejectsPlainHttp() {

        final String url = server.url("/.well-known/openid-configuration")
                                 .toString();

        assertThrows(StandardValidationException.class, () -> new OAuth2UserPasswordFlow(url, "my-client", "alice", "secret123", "openid"));
        assertEquals(0, server.getRequestCount());
    }

    @Test
    void requestAccessTokenSendsFormAndParsesToken() throws InterruptedException {

        final OAuth2UserPasswordFlow flow = createFlow("openid profile").startFlow();
        server.enqueue(new MockResponse.Builder().body("""
                {
                  "access_token": "token-1",
                  "token_type": "Bearer",
                  "expires_in": 3600
                }
                """)
                                                 .build());

        final OAuth2AccessToken token = flow.requestAccessToken()
                                            .getAccessToken();

        assertNotNull(token);
        assertEquals("token-1", token.value());
        assertFalse(token.isExpired());

        final RecordedRequest request = server.takeRequest();
        assertEquals("POST", request.getMethod());
        assertEquals("/token", request.getTarget());
        assertEquals("application/x-www-form-urlencoded", request.getHeaders()
                                                                 .get("Content-Type"));
        final Set<String> formParams = Arrays.stream(request.getBody()
                                                            .utf8()
                                                            .split("&"))
                                             .collect(Collectors.toSet());
        assertEquals(Set.of("grant_type=password", "username=alice", "password=secret123", "scope=openid+profile", "client_id=my-client"), formParams);
    }

    @Test
    void refreshAccessTokenRequestsNewToken() throws InterruptedException {

        final OAuth2UserPasswordFlow flow = createFlow(null);
        server.enqueue(new MockResponse.Builder().body("{\"access_token\":\"first\",\"token_type\":\"Bearer\",\"expires_in\":3600}")
                                                 .build());
        server.enqueue(new MockResponse.Builder().body("{\"access_token\":\"second\",\"token_type\":\"Bearer\",\"expires_in\":3600}")
                                                 .build());

        flow.startFlow()
            .requestAccessToken();
        assertEquals("first", flow.getAccessToken()
                                  .value());

        flow.refreshAccessToken();
        assertEquals("second", flow.getAccessToken()
                                   .value());
    }

    @Test
    void requestAccessTokenThrowsOnErrorResponse() throws InterruptedException {

        final OAuth2UserPasswordFlow flow = createFlow("openid").startFlow();
        server.enqueue(new MockResponse.Builder().code(400)
                                                 .body("{\"error\":\"invalid_grant\"}")
                                                 .build());

        assertThrows(OAuth2RequestException.class, flow::requestAccessToken);
    }

    @Test
    void requestAccessTokenThrowsUncheckedIoExceptionOnConnectionFailure() throws InterruptedException {

        final OAuth2UserPasswordFlow flow = createFlow("openid").startFlow();
        server.close();

        assertThrows(UncheckedIOException.class, flow::requestAccessToken);
    }

    @Test
    void requestAccessTokenRestoresInterruptFlagAndThrowsFlowInterruptedException() throws InterruptedException {

        final OAuth2UserPasswordFlow flow = createFlow("openid").startFlow();
        Thread.currentThread()
              .interrupt();
        try {
            assertThrows(OAuth2FlowInterruptedException.class, flow::requestAccessToken);
            assertTrue(Thread.currentThread()
                             .isInterrupted());
        } finally {
            Thread.interrupted();
        }
    }

}
