package net.nikomitk.ssoauth2.util;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.sun.net.httpserver.HttpHandler;
import com.sun.net.httpserver.HttpServer;
import net.nikomitk.ssoauth2.dto.OAuth2Endpoint;
import net.nikomitk.ssoauth2.dto.OAuth2TokenResponse;
import net.nikomitk.ssoauth2.tokens.OAuth2AccessToken;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

import java.io.IOException;
import java.net.BindException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.time.Instant;
import java.util.Optional;
import java.util.concurrent.ScheduledThreadPoolExecutor;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class CoreUtilTest {

    private HttpServer server;
    private ScheduledThreadPoolExecutor scheduler;

    @AfterEach
    void cleanUp() {

        if (server != null) {
            server.stop(0);
        }
        if (scheduler != null) {
            scheduler.shutdownNow();
        }
    }

    // generateRandomString

    @ParameterizedTest
    @CsvSource({"0, 0", "32, 43", "96, 128"})
    void generateRandomStringReturnsUnpaddedBase64UrlOfByteCount(final int byteCount, final int expectedLength) {

        assertEquals(expectedLength, CoreUtil.generateRandomString(byteCount)
                                             .length());
    }

    @Test
    void generateRandomStringUsesOnlyUrlSafeCharacters() {

        assertTrue(CoreUtil.generateRandomString(96)
                           .matches("[A-Za-z0-9_-]*"));
    }

    @Test
    void generateRandomStringReturnsDifferentValuesOnEachCall() {

        assertNotEquals(CoreUtil.generateRandomString(32), CoreUtil.generateRandomString(32));
    }

    @Test
    void generateRandomStringPassesRandomBytesOfRequestedLengthToEncoder() {

        final String result = CoreUtil.generateRandomString(16, bytes -> "length=" + bytes.length);

        assertEquals("length=16", result);
    }

    // defaultHttpClient / createObjectMapper / requestBuilder

    @Test
    void defaultHttpClientReturnsSharedInstanceWithConnectTimeout() {

        final HttpClient client = CoreUtil.defaultHttpClient();

        assertSame(client, CoreUtil.defaultHttpClient());
        assertEquals(Optional.of(Duration.ofSeconds(30)), client.connectTimeout());
    }

    @Test
    void createObjectMapperReturnsNewInstanceOnEachCall() {

        assertNotSame(CoreUtil.createObjectMapper(), CoreUtil.createObjectMapper());
    }

    @Test
    void createObjectMapperIgnoresUnknownProperties() throws IOException {

        final ObjectMapper mapper = CoreUtil.createObjectMapper();

        final OAuth2Endpoint endpoint = mapper.readValue("{\"issuer\": \"https://issuer.example\", \"unknown\": 1}", OAuth2Endpoint.class);

        assertEquals("https://issuer.example", endpoint.getIssuer());
    }

    @Test
    void requestBuilderSetsUriDefaultTimeoutAndUserAgent() {

        final URI uri = URI.create("https://issuer.example/token");

        final HttpRequest request = CoreUtil.requestBuilder(uri)
                                            .GET()
                                            .build();

        assertEquals(uri, request.uri());
        assertEquals(Optional.of(CoreUtil.DEFAULT_HTTP_TIMEOUT), request.timeout());
        assertEquals(Optional.of(CoreUtil.DEFAULT_USER_AGENT), request.headers()
                                                                      .firstValue("User-Agent"));
    }

    @Test
    void requestBuilderRejectsNullUri() {

        assertThrows(NullPointerException.class, () -> CoreUtil.requestBuilder(null));
    }

    // isValidBase64Url

    @ParameterizedTest
    @ValueSource(strings = {"", "ab", "e30", "AAAA", "-_8", "A_-9", "eyJhbGciOiJIUzI1NiJ9", "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"})
    void isValidBase64UrlAcceptsUnpaddedBase64Url(final String value) {

        assertTrue(CoreUtil.isValidBase64Url(value));
    }

    @ParameterizedTest
    @ValueSource(strings = {"e30=", "e30==", "=", "*", "a+b/", "a b", " ", "a\n", "e30\n", "äöü", "a.b"})
    void isValidBase64UrlRejectsCharactersOutsideTheAlphabet(final String value) {

        assertFalse(CoreUtil.isValidBase64Url(value));
    }

    @ParameterizedTest
    @ValueSource(strings = {"a", "abcde", "abcdefghi"})
    void isValidBase64UrlRejectsLengthsThatAreOneModuloFour(final String value) {

        assertFalse(CoreUtil.isValidBase64Url(value));
    }

    @Test
    void isValidBase64UrlRejectsNull() {

        assertFalse(CoreUtil.isValidBase64Url(null));
    }

    // createAccessToken

    @Test
    void createAccessTokenIsValidUntilReceivedAtPlusExpiresIn() {

        final OAuth2TokenResponse response = new OAuth2TokenResponse("access", "Bearer", 3600, "refresh", null);

        final OAuth2AccessToken token = CoreUtil.createAccessToken(response);

        assertEquals("access", token.value());
        assertEquals(response.receivedAt()
                             .plusSeconds(3600), token.expiresAt());
    }

    @ParameterizedTest
    @ValueSource(ints = {0, -1})
    void createAccessTokenIsAlreadyExpiredWhenExpiresInIsNotPositive(final int expiresIn) {

        final OAuth2TokenResponse response = new OAuth2TokenResponse("access", "Bearer", expiresIn, "refresh", null);

        final OAuth2AccessToken token = CoreUtil.createAccessToken(response);

        assertEquals(response.receivedAt()
                             .plusSeconds(expiresIn), token.expiresAt());
        assertTrue(token.isExpired());
    }

    @Test
    void createAccessTokenUsesInstantMaxWhenExpiresInIsNull() {

        final OAuth2TokenResponse response = new OAuth2TokenResponse("access", "Bearer", null, "refresh", null);

        assertEquals(Instant.MAX, CoreUtil.createAccessToken(response)
                                          .expiresAt());
    }

    @Test
    void createAccessTokenUsesInstantMaxWhenExpiresInIsMissingFromTheJsonResponse() throws IOException {

        final OAuth2TokenResponse response = CoreUtil.createObjectMapper()
                                                     .readValue("{\"access_token\":\"access\",\"token_type\":\"Bearer\"}", OAuth2TokenResponse.class);

        assertEquals(Instant.MAX, CoreUtil.createAccessToken(response)
                                          .expiresAt());
    }

    @Test
    void createAccessTokenRejectsNullResponse() {

        assertThrows(NullPointerException.class, () -> CoreUtil.createAccessToken(null));
    }

    // createScheduler

    @Test
    void createSchedulerRunsTasksOnNamedDaemonThread() throws Exception {

        scheduler = CoreUtil.createScheduler();

        final Thread thread = scheduler.schedule(Thread::currentThread, 0, TimeUnit.MILLISECONDS)
                                       .get(5, TimeUnit.SECONDS);

        assertEquals("oauth2-timeout", thread.getName());
        assertTrue(thread.isDaemon());
    }

    @Test
    void createSchedulerRemovesCancelledTasksFromQueue() {

        scheduler = CoreUtil.createScheduler();

        assertTrue(scheduler.getRemoveOnCancelPolicy());
    }

    // createHttpServer / sendResponse

    private HttpServer startServer(final int port) throws IOException {

        final HttpServer started = CoreUtil.createHttpServer(port);
        started.start();
        return started;
    }

    private URI serve(final HttpHandler handler) throws IOException {

        server = startServer(0);
        server.createContext("/test", handler);
        return URI.create("http://127.0.0.1:" + server.getAddress()
                                                      .getPort() + "/test");
    }

    @Test
    void createHttpServerBindsToLoopbackWithAssignedPort() throws IOException {

        server = startServer(0);

        assertTrue(server.getAddress()
                         .getAddress()
                         .isLoopbackAddress());
        assertTrue(server.getAddress()
                         .getPort() > 0);
    }

    @Test
    void createHttpServerFailsIfPortIsAlreadyInUse() throws IOException {

        server = startServer(0);
        final int usedPort = server.getAddress()
                                   .getPort();

        assertThrows(BindException.class, () -> CoreUtil.createHttpServer(usedPort));
    }

    @Test
    void sendResponseWritesStatusAndBody() throws Exception {

        final URI uri = serve(exchange -> CoreUtil.sendResponse(exchange, 201, "hello"));

        final HttpResponse<String> response = CoreUtil.defaultHttpClient()
                                                      .send(HttpRequest.newBuilder(uri)
                                                                       .build(), HttpResponse.BodyHandlers.ofString());

        assertEquals(201, response.statusCode());
        assertEquals("hello", response.body());
        assertEquals(Optional.of("text/plain; charset=utf-8"), response.headers()
                                                                       .firstValue("Content-Type"));
    }

    @Test
    void sendResponseHandlesNonAsciiBody() throws Exception {

        final URI uri = serve(exchange -> CoreUtil.sendResponse(exchange, 200, "äöü€"));

        final HttpResponse<String> response = CoreUtil.defaultHttpClient()
                                                      .send(HttpRequest.newBuilder(uri)
                                                                       .build(), HttpResponse.BodyHandlers.ofString());

        assertEquals("äöü€", response.body());
    }

}
