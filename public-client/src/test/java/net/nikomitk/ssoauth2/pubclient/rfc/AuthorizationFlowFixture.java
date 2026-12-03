package net.nikomitk.ssoauth2.pubclient.rfc;

import mockwebserver3.MockResponse;
import mockwebserver3.MockWebServer;
import mockwebserver3.RecordedRequest;
import net.nikomitk.ssoauth2.configuration.OAuth2FlowAdvancedConfiguration;
import net.nikomitk.ssoauth2.dto.OAuth2Endpoint;
import net.nikomitk.ssoauth2.pubclient.authcodeflow.AuthCodeFlowConfiguration;
import net.nikomitk.ssoauth2.pubclient.authcodeflow.OAuth2AuthCodeFlow;
import net.nikomitk.ssoauth2.security.PKCE;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;

import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;
import java.net.URI;
import java.net.URLDecoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.time.Duration;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;

abstract class AuthorizationFlowFixture {

    static final String CLIENT_ID = "test-client";
    static final String TOKEN_RESPONSE = """
            {"access_token":"sample","token_type":"Bearer","expires_in":3600,"scope":"read","refresh_token":"refresh-one"}
            """;
    MockWebServer server;
    HttpClient client;
    OAuth2AuthCodeFlow flow;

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
    void stopServer() {

        try {
            if (flow != null) {
                flow.reset();
            }
        } finally {
            server.close();
            client.close();
        }
    }

    private static SSLContext localhostTls() throws Exception {

        // Only this test client trusts the mock server's self-signed localhost certificate.
        final char[] password = "changeit".toCharArray();
        final KeyStore keys = KeyStore.getInstance("PKCS12");
        try (final var input = AuthorizationFlowFixture.class.getResourceAsStream("/rfc/localhost.p12")) {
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

    OAuth2Endpoint endpoint(final String authorizationPath, final String revocationUrl) {

        return new OAuth2Endpoint(server.url("/")
                                        .toString(), server.url(authorizationPath)
                                                           .toString(), server.url("/token")
                                                                              .toString(), null, revocationUrl, null, List.of("code"), null, null, List.of("authorization_code", "refresh_token"), null, List.of("read", "write"), List.of("S256"));
    }

    Map<String, String> start(final OAuth2Endpoint endpoint, final PKCE pkce) {

        final OAuth2FlowAdvancedConfiguration advancedConfiguration = OAuth2FlowAdvancedConfiguration.builder()
                                                                                                     .httpClient(client)
                                                                                                     .httpTimeout(Duration.ofSeconds(3))
                                                                                                     .build();

        final var config = AuthCodeFlowConfiguration.builder()
                                                    .endpoint(endpoint)
                                                    .clientID(CLIENT_ID)
                                                    .pkce(pkce)
                                                    .scope("read write")
                                                    .advancedConfiguration(advancedConfiguration)
                                                    .authTimeout(Duration.ofSeconds(10))
                                                    .build();
        flow = new OAuth2AuthCodeFlow(config);
        return startConfiguredFlow();
    }

    Map<String, String> startConfiguredFlow() {

        flow.startFlow();
        return parameters(URI.create(flow.getAuthUri())
                             .getRawQuery());
    }

    Map<String, String> start() {

        return start(endpoint("/authorize", server.url("/revoke")
                                                  .toString()), PKCE.S256);
    }

    static Map<String, String> parameters(final String encoded) {

        final Map<String, String> result = new HashMap<>();
        for (final String pair : encoded.split("&")) {
            final String[] field = pair.split("=", 2);
            final String key = URLDecoder.decode(field[0], StandardCharsets.UTF_8);
            final String value = field.length == 1 ? "" : URLDecoder.decode(field[1], StandardCharsets.UTF_8);
            assertNull(result.put(key, value), "Repeated OAuth parameter: " + key);
        }
        return result;
    }

    int callback(final String redirectUri, final String query) throws Exception {

        final var request = HttpRequest.newBuilder(URI.create(redirectUri + "?" + query))
                                       .timeout(Duration.ofSeconds(3))
                                       .GET()
                                       .build();
        return client.send(request, HttpResponse.BodyHandlers.discarding())
                     .statusCode();
    }

    RecordedRequest nextRequest() throws InterruptedException {

        final var request = server.takeRequest(3, TimeUnit.SECONDS);
        assertNotNull(request, "Expected an OAuth request at the mock server");
        return request;
    }

    void reply(final String body) {

        server.enqueue(new MockResponse.Builder().addHeader("Content-Type", "application/json")
                                                 .body(body)
                                                 .build());
    }

    RecordedRequest exchangeCode(final Map<String, String> authorization, final String tokenResponse) throws Exception {

        assertEquals(200, callback(authorization.get("redirect_uri"), "code=code%2B1&state=" + authorization.get("state")));
        reply(tokenResponse);
        flow.requestAccessToken();
        return nextRequest();
    }

}
