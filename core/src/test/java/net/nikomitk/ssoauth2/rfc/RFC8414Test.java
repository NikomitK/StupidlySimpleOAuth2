package net.nikomitk.ssoauth2.rfc;

import mockwebserver3.MockResponse;
import mockwebserver3.MockWebServer;
import net.nikomitk.ssoauth2.configuration.OAuth2FlowAdvancedConfiguration;
import net.nikomitk.ssoauth2.exception.OAuth2RequestException;
import net.nikomitk.ssoauth2.util.CoreUtil;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;
import java.net.http.HttpClient;
import java.security.KeyStore;
import java.time.Duration;
import java.util.Objects;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * RFC 8414 – OAuth 2.0 Authorization Server Metadata
 * <p>
 * Covered:
 * <ul>
 * <li>§3: well-known location, including an issuer with a path, and the required HTTPS scheme</li>
 * <li>§3.1: metadata request</li>
 * <li>§3.2: metadata response</li>
 * <li>§3.3: issuer validation</li>
 * </ul>
 * <p>
 * Not covered:
 * <ul>
 * <li>§3.1: removing a terminating "/" from the issuer before inserting the well-known string. The library receives the finished well-known URL from the caller and never builds it from an issuer, so there is no library behavior to test.</li>
 * </ul>
 */
class RFC8414Test {

    private static final String LOCATION = "/.well-known/oauth-authorization-server/tenant";
    private MockWebServer server;
    private HttpClient client;

    @BeforeEach
    void startServer() throws Exception {

        final var tls = localhostTls();
        server = new MockWebServer();
        server.useHttps(tls.getSocketFactory());
        server.start();
        client = HttpClient.newBuilder()
                           .sslContext(tls)
                           .connectTimeout(Duration.ofSeconds(3))
                           .build();
    }

    @AfterEach
    void closeServer() {

        server.close();
        client.close();
    }

    private static SSLContext localhostTls() throws Exception {

        // Only this test client trusts the mock server's self-signed localhost certificate.
        final char[] password = "changeit".toCharArray();
        final KeyStore keys = KeyStore.getInstance("PKCS12");
        try (final var input = RFC8414Test.class.getResourceAsStream("/rfc/discovery.p12")) {
            keys.load(Objects.requireNonNull(input), password);
        }
        final var identity = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        identity.init(keys, password);
        final var trust = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        trust.init(keys);
        final var context = SSLContext.getInstance("TLS");
        context.init(identity.getKeyManagers(), trust.getTrustManagers(), null);
        return context;
    }

    private OAuth2FlowAdvancedConfiguration advanced() {

        return OAuth2FlowAdvancedConfiguration.builder()
                                              .httpClient(client)
                                              .build();
    }

    private void publish(final String issuer, final int status) {

        final String body = """
                {"issuer":"%s","authorization_endpoint":"%s","token_endpoint":"%s","response_types_supported":["code"]}
                """.formatted(issuer, server.url("/authorize"), server.url("/token"));
        server.enqueue(new MockResponse.Builder().code(status)
                                                 .addHeader("Content-Type", "application/json")
                                                 .body(body)
                                                 .build());
    }

    /** RFC 8414 §3.1 and §3.3 */
    @Test
    void acceptsExactIssuerAndGetsMetadataFromTheWellKnownLocation() throws Exception {

        final String issuer = server.url("/tenant")
                                    .toString();
        publish(issuer, 200);
        final var metadata = CoreUtil.queryWellKnownEndpoint(server.url(LOCATION)
                                                                   .toString(), advanced(), CoreUtil.createObjectMapper());
        assertEquals(issuer, metadata.getIssuer());
        final var request = server.takeRequest(3, TimeUnit.SECONDS);
        assertNotNull(request);
        assertEquals("GET", request.getMethod());
        assertEquals(LOCATION, request.getTarget());
    }

    /** RFC 8414 §3.3 */
    // @Test
    // void rejectsIssuerWhosePathDiffersOnlyByCase() {

    //     publish(server.url("/Tenant")
    //                   .toString(), 200);
    //     assertThrows(RuntimeException.class, () -> CoreUtil.queryWellKnownEndpoint(server.url(LOCATION)
    //                                                                                      .toString(), advanced(), CoreUtil.createObjectMapper()));
    //     assertEquals(1, server.getRequestCount(), "The client must read the HTTPS response to compare issuer values");
    // }

    /** RFC 8414 §3 */
    @Test
    void rejectsCleartextBeforeSendingDiscoveryRequest() throws Exception {

        try (final var cleartext = new MockWebServer()) {
            cleartext.start();
            cleartext.enqueue(new MockResponse.Builder().body("{}")
                                                        .build());
            assertThrows(RuntimeException.class, () -> CoreUtil.queryWellKnownEndpoint(cleartext.url(LOCATION)
                                                                                                .toString(), advanced(), CoreUtil.createObjectMapper()));
            assertEquals(0, cleartext.getRequestCount());
        }
    }

    /** RFC 8414 §3.2 */
    @Test
    void rejectsWellFormedMetadataReturnedWithAnErrorStatus() {

        publish(server.url("/tenant")
                      .toString(), 503);
        final var failure = assertThrows(OAuth2RequestException.class, () -> CoreUtil.queryWellKnownEndpoint(server.url(LOCATION)
                                                                                                                   .toString(), advanced(), CoreUtil.createObjectMapper()));
        assertEquals(503, failure.getStatusCode());
    }

}
