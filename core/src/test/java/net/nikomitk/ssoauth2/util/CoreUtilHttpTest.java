package net.nikomitk.ssoauth2.util;

import com.fasterxml.jackson.core.JsonProcessingException;
import mockwebserver3.MockResponse;
import mockwebserver3.MockWebServer;
import mockwebserver3.RecordedRequest;
import net.nikomitk.ssoauth2.configuration.OAuth2FlowAdvancedConfiguration;
import net.nikomitk.ssoauth2.dto.OAuth2Endpoint;
import net.nikomitk.ssoauth2.dto.OAuth2TokenResponse;
import net.nikomitk.ssoauth2.exception.OAuth2RequestException;
import net.nikomitk.ssoauth2.exception.StandardValidationException;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.io.IOException;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;

import static net.nikomitk.ssoauth2.util.CoreUtil.defaultHttpClient;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class CoreUtilHttpTest {

    private static final String WELL_KNOWN_JSON = """
            {
              "issuer": "https://issuer.example",
              "authorization_endpoint": "https://issuer.example/authorize",
              "token_endpoint": "https://issuer.example/token",
              "some_unknown_field": "must be ignored"
            }
            """;
    private static final String TOKEN_JSON = """
            {
              "access_token": "access",
              "token_type": "Bearer",
              "expires_in": 3600,
              "refresh_token": "refresh"
            }
            """;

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

    private String wellKnownUrl() {

        return server.url("/.well-known/openid-configuration")
                     .toString();
    }

    @SuppressWarnings("deprecation") // the mock server speaks plain HTTP
    private static OAuth2FlowAdvancedConfiguration plainHttp() {

        return OAuth2FlowAdvancedConfiguration.builder()
                                              .allowPlainHttp(true)
                                              .build();
    }

    private HttpRequest tokenRequest() {

        return CoreUtil.requestBuilder(server.url("/token")
                                             .uri())
                       .header("Content-Type", "application/x-www-form-urlencoded")
                       .POST(HttpRequest.BodyPublishers.ofString("grant_type=password"))
                       .build();
    }

    @Test
    void queryWellKnownEndpointParsesEndpointAndIgnoresUnknownFields() {

        server.enqueue(new MockResponse.Builder().body(WELL_KNOWN_JSON)
                                                 .build());

        final OAuth2Endpoint endpoint = CoreUtil.queryWellKnownEndpoint(wellKnownUrl(), plainHttp());

        assertEquals("https://issuer.example", endpoint.getIssuer());
        assertEquals("https://issuer.example/authorize", endpoint.getAuthorizationEndpoint());
        assertEquals("https://issuer.example/token", endpoint.getTokenEndpoint());
    }

    @Test
    void queryWellKnownEndpointSendsGetWithDefaultUserAgent() throws InterruptedException {

        server.enqueue(new MockResponse.Builder().body(WELL_KNOWN_JSON)
                                                 .build());

        CoreUtil.queryWellKnownEndpoint(wellKnownUrl(), plainHttp());

        final RecordedRequest request = server.takeRequest();
        assertEquals("GET", request.getMethod());
        assertEquals("/.well-known/openid-configuration", request.getTarget());
        assertEquals(CoreUtil.DEFAULT_USER_AGENT, request.getHeaders()
                                                         .get("User-Agent"));
    }

    @ParameterizedTest
    @ValueSource(ints = {204, 301, 404, 500})
    void queryWellKnownEndpointRejectsNon200Status(final int status) {

        server.enqueue(new MockResponse.Builder().code(status)
                                                 .build());

        final RuntimeException exception = assertThrows(RuntimeException.class, () -> CoreUtil.queryWellKnownEndpoint(wellKnownUrl(), plainHttp()));

        assertTrue(exception.getMessage()
                            .contains(String.valueOf(status)));
    }

    @Test
    void queryWellKnownEndpointWrapsInvalidJson() {

        server.enqueue(new MockResponse.Builder().body("this is not json")
                                                 .build());

        final RuntimeException exception = assertThrows(RuntimeException.class, () -> CoreUtil.queryWellKnownEndpoint(wellKnownUrl(), plainHttp()));

        assertInstanceOf(JsonProcessingException.class, exception.getCause());
    }

    @Test
    void queryWellKnownEndpointWrapsConnectionFailure() {

        final String url = wellKnownUrl();
        server.close();

        final RuntimeException exception = assertThrows(RuntimeException.class, () -> CoreUtil.queryWellKnownEndpoint(url, plainHttp()));

        assertInstanceOf(IOException.class, exception.getCause());
    }

    @Test
    void queryWellKnownEndpointRestoresInterruptFlagAndWrapsInterruptedException() {

        server.enqueue(new MockResponse.Builder().body(WELL_KNOWN_JSON)
                                                 .build());
        final String url = wellKnownUrl();

        // HttpClient.send() throws InterruptedException immediately if the flag is already set
        Thread.currentThread()
              .interrupt();
        try {
            final RuntimeException exception = assertThrows(RuntimeException.class, () -> CoreUtil.queryWellKnownEndpoint(url, plainHttp()));

            assertInstanceOf(InterruptedException.class, exception.getCause());
            assertTrue(Thread.currentThread()
                             .isInterrupted());
        } finally {
            // clear the flag so it doesn't leak into other tests
            Thread.interrupted();
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"http://localhost/.well-known/openid-configuration", "HTTP://localhost/.well-known/openid-configuration", "ftp://localhost/x", "file:///etc/passwd", "localhost/x"})
    void queryWellKnownEndpointRejectsNonHttpsUrlsWithoutSendingARequest(final String url) {

        assertThrows(StandardValidationException.class, () -> CoreUtil.queryWellKnownEndpoint(url));
        assertEquals(0, server.getRequestCount());
    }

    @Test
    void queryWellKnownEndpointAllowsPlainHttpOnlyWhenConfigured() {

        server.enqueue(new MockResponse.Builder().body(WELL_KNOWN_JSON)
                                                 .build());

        assertThrows(StandardValidationException.class, () -> CoreUtil.queryWellKnownEndpoint(wellKnownUrl()));
        assertDoesNotThrow(() -> CoreUtil.queryWellKnownEndpoint(wellKnownUrl(), plainHttp()));
    }

    @Test
    @SuppressWarnings("deprecation")
    void queryWellKnownEndpointUsesUserAgentOfTheAdvancedConfiguration() throws InterruptedException {

        server.enqueue(new MockResponse.Builder().body(WELL_KNOWN_JSON)
                                                 .build());
        final var configuration = OAuth2FlowAdvancedConfiguration.builder()
                                                                 .allowPlainHttp(true)
                                                                 .userAgent("custom-agent/1.0")
                                                                 .build();

        CoreUtil.queryWellKnownEndpoint(wellKnownUrl(), configuration);

        assertEquals("custom-agent/1.0", server.takeRequest()
                                               .getHeaders()
                                               .get("User-Agent"));
    }

    @Test
    void queryWellKnownEndpointRejectsNullArguments() {

        final var configuration = plainHttp();
        assertThrows(NullPointerException.class, () -> CoreUtil.queryWellKnownEndpoint(null, configuration, CoreUtil.createObjectMapper()));
        assertThrows(NullPointerException.class, () -> CoreUtil.queryWellKnownEndpoint(wellKnownUrl(), null, CoreUtil.createObjectMapper()));
        assertThrows(NullPointerException.class, () -> CoreUtil.queryWellKnownEndpoint(wellKnownUrl(), configuration, null));
    }

    @Test
    void requestTokenParsesTokenResponse() throws Exception {

        server.enqueue(new MockResponse.Builder().body(TOKEN_JSON)
                                                 .build());

        final OAuth2TokenResponse response = CoreUtil.requestToken(defaultHttpClient(), tokenRequest(), true);

        assertEquals("access", response.accessToken());
        assertEquals("Bearer", response.tokenType());
        assertEquals(3600, response.expiresIn());
        assertEquals("refresh", response.refreshToken());
        assertNotNull(response.receivedAt());
    }

    @Test
    void requestTokenSendsRequestUnchanged() throws Exception {

        server.enqueue(new MockResponse.Builder().body(TOKEN_JSON)
                                                 .build());

        CoreUtil.requestToken(defaultHttpClient(), tokenRequest(), true);

        final RecordedRequest request = server.takeRequest();
        assertEquals("POST", request.getMethod());
        assertEquals("/token", request.getTarget());
        assertEquals("application/x-www-form-urlencoded", request.getHeaders()
                                                                 .get("Content-Type"));
        assertEquals(CoreUtil.DEFAULT_USER_AGENT, request.getHeaders()
                                                         .get("User-Agent"));
        assertEquals("grant_type=password", request.getBody()
                                                   .utf8());
    }

    @ParameterizedTest
    @ValueSource(ints = {400, 401, 500})
    void requestTokenThrowsRequestExceptionWithStatusAndBodyOnError(final int status) {

        server.enqueue(new MockResponse.Builder().code(status)
                                                 .body("{\"error\":\"invalid_grant\"}")
                                                 .build());

        final OAuth2RequestException exception = assertThrows(OAuth2RequestException.class, () -> CoreUtil.requestToken(defaultHttpClient(), tokenRequest(), true));

        assertTrue(exception.getMessage()
                            .contains(String.valueOf(status)));
        assertTrue(exception.getMessage()
                            .contains("invalid_grant"));
    }

    @Test
    void requestTokenThrowsJsonProcessingExceptionOnInvalidJson() {

        server.enqueue(new MockResponse.Builder().body("this is not json")
                                                 .build());

        assertThrows(JsonProcessingException.class, () -> CoreUtil.requestToken(defaultHttpClient(), tokenRequest(), true));
    }

    @Test
    void requestTokenThrowsIoExceptionOnConnectionFailure() {

        final HttpRequest request = tokenRequest();
        server.close();

        assertThrows(IOException.class, () -> CoreUtil.requestToken(defaultHttpClient(), request, true));
    }

    @Test
    void requestTokenRejectsNullArguments() {

        final HttpRequest request = tokenRequest();

        assertThrows(NullPointerException.class, () -> CoreUtil.requestToken(null, request, false));
        assertThrows(NullPointerException.class, () -> CoreUtil.requestToken(defaultHttpClient(), null, false));
    }

    // checkRequestException

    private HttpResponse<String> sendTokenRequest() throws Exception {

        return defaultHttpClient()
                                  .send(tokenRequest(), HttpResponse.BodyHandlers.ofString());
    }

    @Test
    void checkRequestExceptionAcceptsStatus200() throws Exception {

        server.enqueue(new MockResponse.Builder().body(TOKEN_JSON)
                                                 .build());

        final HttpResponse<String> response = sendTokenRequest();

        assertDoesNotThrow(() -> CoreUtil.checkRequestException(response));
    }

    @ParameterizedTest
    @ValueSource(ints = {201, 400, 401, 500})
    void checkRequestExceptionRejectsEveryStatusOtherThan200(final int status) throws Exception {

        server.enqueue(new MockResponse.Builder().code(status)
                                                 .body("error body")
                                                 .build());

        final HttpResponse<String> response = sendTokenRequest();

        final OAuth2RequestException exception = assertThrows(OAuth2RequestException.class, () -> CoreUtil.checkRequestException(response));
        assertTrue(exception.getMessage()
                            .contains(String.valueOf(status)));
        assertTrue(exception.getMessage()
                            .contains("error body"));
    }

}
