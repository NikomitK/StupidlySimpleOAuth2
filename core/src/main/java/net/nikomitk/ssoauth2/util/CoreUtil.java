package net.nikomitk.ssoauth2.util;

import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import lombok.AccessLevel;
import lombok.NoArgsConstructor;
import lombok.NonNull;
import net.nikomitk.ssoauth2.configuration.OAuth2FlowAdvancedConfiguration;
import net.nikomitk.ssoauth2.dto.OAuth2Endpoint;
import net.nikomitk.ssoauth2.dto.OAuth2ErrorResponse;
import net.nikomitk.ssoauth2.dto.OAuth2TokenResponse;
import net.nikomitk.ssoauth2.exception.OAuth2RequestException;
import net.nikomitk.ssoauth2.exception.StandardValidationException;
import net.nikomitk.ssoauth2.tokens.OAuth2AccessToken;
import net.nikomitk.ssoauth2.tokens.OAuth2RefreshToken;
import org.jetbrains.annotations.Contract;
import org.jetbrains.annotations.NotNull;
import org.jetbrains.annotations.Nullable;
import org.jetbrains.annotations.Range;

import java.awt.Desktop;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledThreadPoolExecutor;
import java.util.function.Function;
import java.util.regex.Pattern;

/**
 * Utility class providing shared HTTP, JSON, URL, and concurrency helpers for OAuth2 flows.
 */
@NoArgsConstructor(access = AccessLevel.PRIVATE)
final public class CoreUtil {

    private static final SecureRandom DEFAULT_SECURE_RANDOM = new SecureRandom();

    /**
     * Placeholder printed instead of secret values (tokens, secrets) in {@code toString()} output, so they do not leak into logs.
     */
    public static final String REDACTED = "[REDACTED]";

    private static final Pattern BASE64_URL_PATTERN = Pattern.compile("^[A-Za-z0-9_-]*$");

    private static final ObjectMapper DEFAULT_OBJECT_MAPPER = createObjectMapper();
    /**
     * Default HTTP request timeout (15 seconds).
     */
    public static final Duration DEFAULT_HTTP_TIMEOUT = Duration.ofSeconds(15);
    /**
     * Default HTTP {@code User-Agent} header value.
     */
    public static final String DEFAULT_USER_AGENT = "StupidlySimpleOAuth2/" + Objects.requireNonNullElse(CoreUtil.class.getPackage()
                                                                                                                       .getImplementationVersion(), "dev");
    private static final Base64.Encoder DEFAULT_URL_ENCODER = Base64.getUrlEncoder()
                                                                    .withoutPadding();

    private static final class DefaultHttpClientHolder {

        static final HttpClient INSTANCE = HttpClient.newBuilder()
                                                     .connectTimeout(Duration.ofSeconds(30))
                                                     .build();

    }

    /**
     * Returns the shared, immutable HTTP client with the library's default connect timeout.
     *
     * @return the shared, immutable HTTP client with the library's default timeouts
     */
    @Contract(pure = true)
    public static @NotNull HttpClient defaultHttpClient() {

        return DefaultHttpClientHolder.INSTANCE;
    }

    /**
     * Creates a new ObjectMapper with the library's default configuration. Each call returns a new instance, so it can safely be customized.
     *
     * @return a new, default configured ObjectMapper
     */
    @Contract("-> new")
    public static @NotNull ObjectMapper createObjectMapper() {

        return new ObjectMapper().configure(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES, false)
                                 .configure(DeserializationFeature.USE_BIG_DECIMAL_FOR_FLOATS, true);
    }

    /**
     * Creates a request builder with the library's default timeout and User-Agent already set.
     *
     * @param uri the URI the request is sent to
     * @return a request builder to which the method, headers and body can be added
     */
    @Contract("_ -> new")
    public static @NotNull HttpRequest.Builder requestBuilder(@NonNull final URI uri) {

        return requestBuilder(uri, DEFAULT_HTTP_TIMEOUT, DEFAULT_USER_AGENT);
    }

    /**
     * Creates a request builder with the given timeout and User-Agent (falling back to the library defaults when null).
     *
     * @param uri         the URI the request is sent to
     * @param httpTimeout the request timeout, or null to use {@link #DEFAULT_HTTP_TIMEOUT}
     * @param userAgent   the User-Agent header value, or null to use {@link #DEFAULT_USER_AGENT}
     * @return a request builder to which the method, headers and body can be added
     */
    @Contract("_, _, _ -> new")
    public static @NotNull HttpRequest.Builder requestBuilder(@NonNull final URI uri, @Nullable final Duration httpTimeout, @Nullable final String userAgent) {

        return HttpRequest.newBuilder(uri)
                          .timeout(Objects.requireNonNullElse(httpTimeout, DEFAULT_HTTP_TIMEOUT))
                          .header("User-Agent", Objects.requireNonNullElse(userAgent, DEFAULT_USER_AGENT));
    }

    /**
     * Opens the default system browser at the given URL.
     *
     * @param url the URL to open in the browser
     * @throws UnsupportedOperationException if opening a browser is not supported on the current platform
     * @throws IOException                   if an I/O error occurs while launching the browser
     */
    public static void openBrowser(@NonNull final String url) throws UnsupportedOperationException, IOException {

        final var osName = System.getProperty("os.name");

        if (Desktop.isDesktopSupported() && Desktop.getDesktop()
                                                   .isSupported(Desktop.Action.BROWSE)) {

            Desktop.getDesktop()
                   .browse(URI.create(url));
        } else if ("Linux".equals(osName)) {


            Runtime.getRuntime()
                   .exec(new String[]{"xdg-open", url});


        } else {
            throw new UnsupportedOperationException("Can not open browser on this platform");
        }
    }

    /**
     * Create an HTTP Server that listens on the loopback address and the given port for receiving OAuth2 authorization redirects,
     * as described in <a href="https://www.rfc-editor.org/info/rfc8252/#section-7.3">RFC8252 Section 7.3</a>.
     * The server will use a virtual thread executor.
     *
     * @param port the port to listen on. If the port is 0, a random free port will be used.
     * @return the created HTTP server.
     * @throws IOException If the bound port is already in use, an IOException will be thrown.
     * @see <a href="https://www.rfc-editor.org/info/rfc8252/#section-7.3">RFC8252 Section 7.3</a>
     */
    @Contract("_ -> new")
    public static @NotNull HttpServer createHttpServer(@Range(from = 0, to = 65535) final int port) throws IOException {

        final InetSocketAddress address = new InetSocketAddress(InetAddress.getLoopbackAddress(), port);

        final HttpServer server = HttpServer.create(address, 2);
        server.setExecutor(Executors.newThreadPerTaskExecutor(Thread.ofVirtual()
                                                                    .name("oauth2-redirect-", 0)
                                                                    .factory()));
        return server;
    }

    /**
     * Convenience method to send a response to an HttpExchange. The exchange will be closed after the response is sent.
     *
     * @param exchange the HttpExchange to send the response to.
     * @param responseCode the HTTP status code to send.
     * @param responseBody the response body to send. It will be encoded as UTF-8.
     * @throws IOException If an I/O error occurs while sending the response.
     */
    public static void sendResponse(@NonNull final HttpExchange exchange, final int responseCode, @NonNull final String responseBody) throws IOException {

        try (exchange) {
            final byte[] body = responseBody.getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders()
                    .set("Content-Type", "text/plain; charset=utf-8");
            exchange.sendResponseHeaders(responseCode, body.length);
            exchange.getResponseBody()
                    .write(body);

        }
    }

    /**
     * Generates a random string of the given byte count, encoded as a URL-safe Base64 string without padding.
     *
     * @param byteCount the number of random bytes to generate.
     * @return a random string of the given byte count, encoded as a URL-safe Base64 string without padding.
     * @throws IllegalArgumentException if byteCount is negative
     */
    public static @NotNull String generateRandomString(@Range(from = 0, to = Integer.MAX_VALUE) final int byteCount) {

        return generateRandomString(byteCount, DEFAULT_URL_ENCODER::encodeToString);
    }

    /**
     * Generates a random string of the given byte count, encoded using the provided encoder function.
     *
     * @param byteCount the number of random bytes to generate.
     * @param encoder the function to use for encoding the random bytes.
     * @return a random string of the given byte count, encoded using the provided encoder function.
     * @throws IllegalArgumentException if byteCount is negative.
     */
    public static String generateRandomString(@Range(from = 0, to = Integer.MAX_VALUE) final int byteCount, @NonNull final Function<byte[], String> encoder) {

        if (byteCount < 0) {
            throw new IllegalArgumentException("byteCount must be non-negative");
        }
        final byte[] bytes = new byte[byteCount];
        DEFAULT_SECURE_RANDOM.nextBytes(bytes);
        return encoder.apply(bytes);
    }

    /** Creates a ScheduledThreadPoolExecutor with a single thread, which is a daemon thread and has the name "oauth2-timeout". The executor is configured to remove cancelled tasks from the queue.
     *
     * @return a ScheduledThreadPoolExecutor with a single daemon thread named "oauth2-timeout".
     */
    @Contract("-> new")
    public static @NotNull ScheduledThreadPoolExecutor createScheduler() {

        final ScheduledThreadPoolExecutor s = new ScheduledThreadPoolExecutor(1, Thread.ofPlatform()
                                                                                       .name("oauth2-timeout")
                                                                                       .daemon()
                                                                                       .factory());
        s.setRemoveOnCancelPolicy(true);
        return s;
    }

    /**
     * Creates an OAuth2Endpoint by querying an OAuth2 well-known discovery endpoint as described in
     * <a href="https://www.rfc-editor.org/info/rfc8414/#section-3">RFC8414 Section 3</a>.
     * <p>
     * The HTTP client, timeout and {@code User-Agent} of the given advanced configuration are used for the request. The metadata must be
     * retrieved over TLS, so only {@code https://} URLs are accepted, unless
     * {@link OAuth2FlowAdvancedConfiguration#allowPlainHttp()} is set. The scheme is checked before any request is sent.
     *
     * @param wellKnownEndpoint a valid URI to the well known endpoint
     * @param configuration     the advanced configuration providing the HTTP client, timeout, User-Agent and the plain HTTP setting
     * @param objectMapper      the ObjectMapper to use
     * @return an initialized instance of OAuth2Endpoint
     * @throws StandardValidationException if the URL is malformed or its scheme is not allowed
     * @see <a href="https://www.rfc-editor.org/info/rfc8414/#section-3">RFC8414 Section 3</a>
     */
    @Contract("_, _, _ -> new")
    @SuppressWarnings("deprecation") // allowPlainHttp is discouraged for users, but evaluated here
    public static @NotNull OAuth2Endpoint queryWellKnownEndpoint(@NonNull final String wellKnownEndpoint, @NonNull final OAuth2FlowAdvancedConfiguration configuration, @NonNull final ObjectMapper objectMapper) {

        final URI uri = checkedWellKnownUri(wellKnownEndpoint, configuration.allowPlainHttp());
        try {
            final HttpRequest request = requestBuilder(uri, configuration.httpTimeout(), configuration.userAgent()).GET()
                                                                                                                   .build();
            final var response = configuration.httpClient()
                                              .send(request, HttpResponse.BodyHandlers.ofString());
            checkRequestException(response, objectMapper);
            return objectMapper.readValue(response.body(), OAuth2Endpoint.class);
        } catch (final IOException e) {
            throw new UncheckedIOException(e);
        } catch (final InterruptedException e) {
            Thread.currentThread()
                  .interrupt();
            throw new RuntimeException("Interrupted while querying well known endpoint", e);
        }
    }

    /**
     * Creates an OAuth2Endpoint by querying an OAuth2 well-known discovery endpoint as described in
     * <a href="https://www.rfc-editor.org/info/rfc8414/#section-3">RFC8414 Section 3</a>, using the default ObjectMapper.
     *
     * @param wellKnownEndpoint a valid URI to the well known endpoint
     * @param configuration     the advanced configuration providing the HTTP client, timeout, User-Agent and the plain HTTP setting
     * @return an initialized instance of OAuth2Endpoint
     * @throws IllegalArgumentException if the URL is malformed or its scheme is not allowed
     * @see #queryWellKnownEndpoint(String, OAuth2FlowAdvancedConfiguration, ObjectMapper)
     * @see <a href="https://www.rfc-editor.org/info/rfc8414/#section-3">RFC8414 Section 3</a>
     */
    @Contract("_, _ -> new")
    public static @NotNull OAuth2Endpoint queryWellKnownEndpoint(@NonNull final String wellKnownEndpoint, @NonNull final OAuth2FlowAdvancedConfiguration configuration) {

        return queryWellKnownEndpoint(wellKnownEndpoint, configuration, DEFAULT_OBJECT_MAPPER);
    }

    /**
     * Creates an OAuth2Endpoint by querying an OAuth2 well-known discovery endpoint as described in
     * <a href="https://www.rfc-editor.org/info/rfc8414/#section-3">RFC8414 Section 3</a>, using the default advanced configuration and
     * ObjectMapper. Plain HTTP is not allowed, see {@link #queryWellKnownEndpoint(String, OAuth2FlowAdvancedConfiguration)} for customizing
     * the request.
     *
     * @param wellKnownEndpoint a valid HTTPS URI to the well known endpoint
     * @return an initialized instance of OAuth2Endpoint
     * @throws StandardValidationException if the URL is malformed or does not use HTTPS
     * @see <a href="https://www.rfc-editor.org/info/rfc8414/#section-3">RFC8414 Section 3</a>
     */
    @Contract("_ -> new")
    public static @NotNull OAuth2Endpoint queryWellKnownEndpoint(@NonNull final String wellKnownEndpoint) {

        // created on demand: building it in a static initializer would make CoreUtil and the configuration depend on each other's initialization
        return queryWellKnownEndpoint(wellKnownEndpoint, OAuth2FlowAdvancedConfiguration.builder()
                                                                                        .build());
    }

    private static URI checkedWellKnownUri(final String wellKnownEndpoint, final boolean allowPlainHttp) {

        final URI uri = URI.create(wellKnownEndpoint);
        final boolean https = "https".equalsIgnoreCase(uri.getScheme());
        final boolean http = "http".equalsIgnoreCase(uri.getScheme());
        if (!https && !(allowPlainHttp && http)) {
            throw new StandardValidationException(8414, "https://datatracker.ietf.org/doc/html/rfc8414#section-3", "The well-known endpoint must use HTTPS, but was: " + uri.getScheme());
        }
        return uri;
    }

    /**
     * Sends a token request to the token endpoint using the default HTTP client and ObjectMapper, and parses the
     * response described in <a href="https://www.rfc-editor.org/info/rfc6749/#section-5.1">RFC6749 Section 5.1</a>.
     *
     * @param request the token request
     * @return the parsed token response
     * @throws IOException            if an I/O error occurs when sending or receiving
     * @throws InterruptedException   if the operation is interrupted
     * @throws OAuth2RequestException if the server returns a non-200 HTTP status code
     * @see <a href="https://www.rfc-editor.org/info/rfc6749/#section-3.2">RFC6749 Section 3.2</a>
     * @see <a href="https://www.rfc-editor.org/info/rfc6749/#section-5.1">RFC6749 Section 5.1</a>
     */
    @Contract("_ -> new")
    public static @NotNull OAuth2TokenResponse requestToken(@NonNull final HttpRequest request) throws IOException, InterruptedException, OAuth2RequestException {

        return requestToken(defaultHttpClient(), request, false);
    }

    /**
     * Sends a token request to the token endpoint and parses the response described in
     * <a href="https://www.rfc-editor.org/info/rfc6749/#section-5.1">RFC6749 Section 5.1</a>.
     *
     * The request carries credentials and the response carries tokens, which
     * <a href="https://www.rfc-editor.org/info/rfc6749/#section-10.8">MUST NOT be transmitted in the clear</a>, so the token
     * endpoint has to use HTTPS unless plain HTTP is explicitly allowed. The scheme is checked before the request is sent.
     *
     * @param httpClient     the HTTP client to use
     * @param request        the token request
     * @param allowPlainHttp whether a token endpoint that does not use HTTPS is accepted
     * @return the parsed token response
     * @throws StandardValidationException if the token endpoint does not use HTTPS and plain HTTP is not allowed
     * @throws IOException                 if an I/O error occurs when sending or receiving
     * @throws InterruptedException        if the operation is interrupted
     * @throws OAuth2RequestException      if the server returns a non-200 HTTP status code
     * @see <a href="https://www.rfc-editor.org/info/rfc6749/#section-3.2">RFC6749 Section 3.2</a>
     * @see <a href="https://www.rfc-editor.org/info/rfc6749/#section-5.1">RFC6749 Section 5.1</a>
     * @see <a href="https://www.rfc-editor.org/info/rfc6749/#section-10.8">RFC6749 Section 10.8</a>
     */
    @Contract("_, _, _ -> new")
    public static @NotNull OAuth2TokenResponse requestToken(@NonNull final HttpClient httpClient, @NonNull final HttpRequest request, final boolean allowPlainHttp) throws IOException, InterruptedException, OAuth2RequestException {

        if (!isUriHttps(request.uri()) && !allowPlainHttp) {
            throw new StandardValidationException(6749, "https://www.rfc-editor.org/info/rfc6749/#section-10.8", "The token endpoint must use HTTPS, but was: " + request.uri()
                                                                                                                                                                         .getScheme());
        }
        final var response = httpClient.send(request, HttpResponse.BodyHandlers.ofString());
        checkRequestException(response, DEFAULT_OBJECT_MAPPER);
        return DEFAULT_OBJECT_MAPPER.readValue(response.body(), OAuth2TokenResponse.class);
    }

    /**
     * Creates an access token from a token response. The token is valid until the time the response was received plus the
     * response's {@code expires_in} lifetime in seconds as defined in
     * <a href="https://www.rfc-editor.org/info/rfc6749/#section-5.1">RFC6749 Section 5.1</a>.
     * {@code expires_in} is only RECOMMENDED by the RFC. If the server omits it, the token is treated as never expiring
     * ({@link Instant#MAX}), because the library cannot observe rejections by the resource server.
     * A value of {@code 0} or a negative value is a lifetime that has already elapsed, so the token is expired when it is created.
     *
     * @param tokenResponse the parsed token response
     * @return the access token and the instant until it is valid
     * @see <a href="https://www.rfc-editor.org/info/rfc6749/#section-5.1">RFC6749 Section 5.1</a>
     */
    @Contract("_ -> new")
    public static @NotNull OAuth2AccessToken createAccessToken(@NonNull final OAuth2TokenResponse tokenResponse) {

        final Instant validUntil;
        final Integer expiresIn = tokenResponse.expiresIn();
        if (expiresIn == null) {
            validUntil = Instant.MAX;
        } else {
            validUntil = tokenResponse.receivedAt()
                                      .plusSeconds(expiresIn);
        }
        return new OAuth2AccessToken(tokenResponse.accessToken(), validUntil);
    }

    /**
     * Creates a refresh token from a token response. The {@code refresh_token} parameter is optional in
     * <a href="https://www.rfc-editor.org/info/rfc6749/#section-5.1">RFC6749 Section 5.1</a>, so the result is empty if the server did not issue one.
     * A blank value is treated as not issued.
     *
     * @param tokenResponse the parsed token response
     * @return the refresh token, or empty if the response contains none
     * @see <a href="https://www.rfc-editor.org/info/rfc6749/#section-5.1">RFC6749 Section 5.1</a>
     */
    @Contract(pure = true)
    public static @NotNull Optional<OAuth2RefreshToken> createRefreshToken(@NonNull final OAuth2TokenResponse tokenResponse) {

        return Optional.ofNullable(tokenResponse.refreshToken())
                       .filter(value -> !value.isBlank())
                       .map(OAuth2RefreshToken::new);
    }

    /**
     * Verifies that the HTTP response status code is 200 OK, throwing an {@link OAuth2RequestException} (with any parsed
     * <a href="https://www.rfc-editor.org/info/rfc6749/#section-5.2">RFC6749 Section 5.2</a> error response) otherwise.
     *
     * @param response the HTTP response to check
     * @throws OAuth2RequestException if the status code is not 200
     * @see <a href="https://www.rfc-editor.org/info/rfc6749/#section-5.2">RFC6749 Section 5.2</a>
     */
    public static void checkRequestException(@NonNull final HttpResponse<String> response) throws OAuth2RequestException {

        checkRequestException(response, DEFAULT_OBJECT_MAPPER);
    }

    /**
     * Verifies that the HTTP response status code is 200 OK, throwing an {@link OAuth2RequestException} (with any parsed
     * <a href="https://www.rfc-editor.org/info/rfc6749/#section-5.2">RFC6749 Section 5.2</a> error response) otherwise.
     *
     * @param response     the HTTP response to check
     * @param objectMapper the ObjectMapper used to parse an OAuth2 error response body
     * @throws OAuth2RequestException if the status code is not 200
     * @see <a href="https://www.rfc-editor.org/info/rfc6749/#section-5.2">RFC6749 Section 5.2</a>
     */
    public static void checkRequestException(@NonNull final HttpResponse<String> response, @NonNull final ObjectMapper objectMapper) throws OAuth2RequestException {

        if (response.statusCode() == 200) {
            return;
        }
        final OAuth2ErrorResponse errorResponse = parseErrorResponse(response.body(), objectMapper);

        throw new OAuth2RequestException(response, errorResponse);
    }

    /**
     * Attempts to parse a JSON response body into an {@link OAuth2ErrorResponse} as defined in
     * <a href="https://www.rfc-editor.org/info/rfc6749/#section-5.2">RFC6749 Section 5.2</a>,
     * returning null if the body is blank or not a valid OAuth2 error object.
     *
     * @param responseBody the raw HTTP response body
     * @param objectMapper the ObjectMapper used to parse the body
     * @return the parsed {@link OAuth2ErrorResponse}, or null if parsing fails
     * @see <a href="https://www.rfc-editor.org/info/rfc6749/#section-5.2">RFC6749 Section 5.2</a>
     */
    public static @Nullable OAuth2ErrorResponse parseErrorResponse(@Nullable final String responseBody, @NonNull final ObjectMapper objectMapper) {

        if (responseBody == null || responseBody.isBlank()) {
            return null;
        }
        try {
            return objectMapper.readValue(responseBody, OAuth2ErrorResponse.class);
        } catch (final IOException e) {
            return null;
        }
    }

    /**
     * URL-encodes the given string using UTF-8.
     *
     * @param value the string to encode
     * @return the URL-encoded string
     */
    @Contract(pure = true)
    public static @NotNull String urlEncode(@NonNull final String value) {

        return URLEncoder.encode(value, StandardCharsets.UTF_8);
    }

    /**
     * Checks whether the given string is a valid base64url encoding without padding, as defined in
     * <a href="https://www.rfc-editor.org/info/rfc7515/#section-2">RFC7515 Section 2</a>
     * (base64 with the URL- and filename-safe alphabet of
     * <a href="https://www.rfc-editor.org/info/rfc4648/#section-5">RFC4648 Section 5</a> and all trailing {@code =} characters omitted).
     * <p>
     * Only the alphabet {@code A-Z a-z 0-9 - _} and the length are checked, whitespace and padding are rejected.
     * This follows the restriction that no line breaks, whitespace or other additional characters are used when decoding, as required by
     * <a href="https://www.rfc-editor.org/info/rfc7519/#section-7.2">RFC7519 Section 7.2</a> (step 3). Implementation notes on base64url without padding are given in
     * <a href="https://www.rfc-editor.org/info/rfc7515/#appendix-C">RFC7515 Appendix C</a>.
     * The empty string is valid because it is the encoding of the empty octet sequence, which is for example the signature of an unsecured JWT.
     * A length of {@code 1} modulo {@code 4} can never be produced by an encoder and is rejected.
     *
     * @param value the string to check, may be {@code null}
     * @return {@code true} if the value is valid unpadded base64url, {@code false} otherwise (including {@code null})
     * @see <a href="https://www.rfc-editor.org/info/rfc7515/#section-2">RFC7515 Section 2</a>
     * @see <a href="https://www.rfc-editor.org/info/rfc4648/#section-5">RFC4648 Section 5</a>
     * @see <a href="https://www.rfc-editor.org/info/rfc7515/#appendix-C">RFC7515 Appendix C</a>
     * @see <a href="https://www.rfc-editor.org/info/rfc7519/#section-7.2">RFC7519 Section 7.2</a>
     */
    @Contract(value = "null -> false", pure = true)
    public static boolean isValidBase64Url(@Nullable final String value) {

        if (value == null || value.length() % 4 == 1) {
            return false;
        }
        return BASE64_URL_PATTERN.matcher(value)
                                 .matches();
    }

    /**
     * Checks whether the given URI string uses the {@code https} scheme. The scheme is compared case-insensitively, as
     * required by <a href="https://www.rfc-editor.org/info/rfc3986/#section-3.1">RFC3986 Section 3.1</a>.
     * This is used to make sure that credentials and tokens are not transmitted in the clear, see
     * <a href="https://www.rfc-editor.org/info/rfc6749/#section-10.8">RFC6749 Section 10.8</a>.
     *
     * @param uri the URI to check
     * @return {@code true} if the scheme is {@code https}, {@code false} otherwise (including URIs without a scheme)
     * @throws IllegalArgumentException if the string violates RFC2396 and cannot be parsed as a {@link URI}
     * @see #isUriHttps(URI)
     * @see <a href="https://www.rfc-editor.org/info/rfc3986/#section-3.1">RFC3986 Section 3.1</a>
     * @see <a href="https://www.rfc-editor.org/info/rfc6749/#section-10.8">RFC6749 Section 10.8</a>
     */
    @Contract(pure = true)
    public static boolean isUriHttps(@NonNull final String uri) {

        return isUriHttps(URI.create(uri));
    }

    /**
     * Checks whether the given {@link URI} uses the {@code https} scheme. The scheme is compared case-insensitively, as
     * required by <a href="https://www.rfc-editor.org/info/rfc3986/#section-3.1">RFC3986 Section 3.1</a>.
     * This is used to make sure that credentials and tokens are not transmitted in the clear, see
     * <a href="https://www.rfc-editor.org/info/rfc6749/#section-10.8">RFC6749 Section 10.8</a>.
     *
     * @param uri the URI to check
     * @return {@code true} if the scheme is {@code https}, {@code false} otherwise (including URIs without a scheme)
     * @see <a href="https://www.rfc-editor.org/info/rfc3986/#section-3.1">RFC3986 Section 3.1</a>
     * @see <a href="https://www.rfc-editor.org/info/rfc6749/#section-10.8">RFC6749 Section 10.8</a>
     */
    @Contract(pure = true)
    public static boolean isUriHttps(@NonNull final URI uri) {

        return "https".equalsIgnoreCase(uri.getScheme());
    }

}
