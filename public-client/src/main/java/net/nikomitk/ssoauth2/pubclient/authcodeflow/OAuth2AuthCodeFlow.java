package net.nikomitk.ssoauth2.pubclient.authcodeflow;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import lombok.NonNull;
import net.nikomitk.ssoauth2.dto.OAuth2Endpoint;
import net.nikomitk.ssoauth2.dto.OAuth2ErrorCode;
import net.nikomitk.ssoauth2.dto.OAuth2ErrorResponse;
import net.nikomitk.ssoauth2.dto.OAuth2TokenResponse;
import net.nikomitk.ssoauth2.exception.OAuth2FlowInterruptedException;
import net.nikomitk.ssoauth2.exception.OAuth2FlowWrongStateException;
import net.nikomitk.ssoauth2.exception.OAuth2RequestException;
import net.nikomitk.ssoauth2.flows.OAuth2FlowBase;
import net.nikomitk.ssoauth2.flows.types.ResettableFlow;
import net.nikomitk.ssoauth2.pubclient.PubClientUtil;
import net.nikomitk.ssoauth2.pubclient.authcodeflow.states.*;
import net.nikomitk.ssoauth2.security.PKCE;
import net.nikomitk.ssoauth2.states.AuthorizedState;
import net.nikomitk.ssoauth2.tokens.OAuth2AccessToken;
import net.nikomitk.ssoauth2.tokens.OAuth2RefreshToken;
import net.nikomitk.ssoauth2.util.CoreUtil;
import net.nikomitk.ssoauth2.util.HttpFormBodyBuilder;
import net.nikomitk.ssoauth2.util.UrlUtils;
import org.jetbrains.annotations.Contract;
import org.jetbrains.annotations.NotNull;
import org.jetbrains.annotations.Nullable;
import org.jetbrains.annotations.Range;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpRequest;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Optional;

import static net.nikomitk.ssoauth2.util.CoreUtil.createAccessToken;
import static net.nikomitk.ssoauth2.util.CoreUtil.createRefreshToken;
import static net.nikomitk.ssoauth2.util.CoreUtil.requestBuilder;


/**
 * Class encapsulating the OAuth2 Authorization Code flow with PKCE as described in
 * <a href="https://www.rfc-editor.org/info/rfc6749/#section-4.1">RFC6749 Section 4.1</a> and
 * <a href="https://www.rfc-editor.org/info/rfc7636">RFC7636</a>.
 *
 * @see <a href="https://www.rfc-editor.org/info/rfc6749/#section-4.1">RFC6749 Section 4.1</a>
 * @see <a href="https://www.rfc-editor.org/info/rfc7636">RFC7636</a>
 */
@SuppressWarnings({"unused", "UnusedReturnValue"})
public class OAuth2AuthCodeFlow extends OAuth2FlowBase implements ResettableFlow {

    private final AuthCodeFlowConfiguration configuration;
    private final Object lock;

    /**
     * Create a new Instance of the OAuth2AuthCodeFlow with default settings. The authorization server metadata is queried from the
     * given well-known endpoint, which must use HTTPS, as described in
     * <a href="https://www.rfc-editor.org/info/rfc8414/#section-3">RFC8414 Section 3</a>.
     *
     * @param wellKnownEndpoint the well-known-endpoint of your OAuth2 provider. Usually ends with /
     *                          .well-known/openid-configuration
     * @param clientID          the OAuth2 clientID of your public OAuth2 client
     * @param scope             space separated strings, which should be requested from the OAuth2 provider. Example:
     *                          "string1 string2 string3"
     * @param pkce              the {@link PKCE} instance to use for the OAuth2 flow.
     * @see <a href="https://www.rfc-editor.org/info/rfc8414/#section-3">RFC8414 Section 3</a>
     */
    public OAuth2AuthCodeFlow(@NonNull final String wellKnownEndpoint, @NonNull final String clientID, @Nullable final String scope, @NonNull final PKCE pkce) {

        this(CoreUtil.queryWellKnownEndpoint(wellKnownEndpoint), clientID, scope, pkce);
    }

    /**
     * Create a new Instance of the OAuth2AuthCodeFlow with default settings, using already known authorization server metadata.
     *
     * @param endpoint the metadata of your OAuth2 provider
     * @param clientID the OAuth2 clientID of your public OAuth2 client
     * @param scope    space separated strings, which should be requested from the OAuth2 provider. Example:
     *                 "string1 string2 string3"
     * @param pkce     the {@link PKCE} instance to use for the OAuth2 flow.
     */
    public OAuth2AuthCodeFlow(@NonNull final OAuth2Endpoint endpoint, @NonNull final String clientID, @Nullable final String scope, @NonNull final PKCE pkce) {

        this(AuthCodeFlowConfiguration.builder()
                                      .endpoint(endpoint)
                                      .clientID(clientID)
                                      .scope(scope)
                                      .pkce(pkce)
                                      .build());
    }

    /**
     * Create a new Instance of the OAuth2AuthCodeFlow with custom settings, for example advanced HTTP settings.
     *
     * @param configuration an initialized configuration object
     */
    public OAuth2AuthCodeFlow(@NonNull final AuthCodeFlowConfiguration configuration) {

        this(configuration, new Object());
    }

    private OAuth2AuthCodeFlow(final AuthCodeFlowConfiguration configuration, final Object lock) {

        super(lock, new Initial(), configuration);
        this.lock = lock;
        this.configuration = configuration;
    }

    /**
     * Returns the URI that a user can use to authorize, constructed according to
     * <a href="https://www.rfc-editor.org/info/rfc6749/#section-4.1.1">RFC6749 Section 4.1.1</a> and
     * <a href="https://www.rfc-editor.org/info/rfc7636/#section-4.3">RFC7636 Section 4.3</a>.
     *
     * @return the authorization URI
     * @see <a href="https://www.rfc-editor.org/info/rfc6749/#section-4.1.1">RFC6749 Section 4.1.1</a>
     * @see <a href="https://www.rfc-editor.org/info/rfc7636/#section-4.3">RFC7636 Section 4.3</a>
     */
    @Contract(pure = true)
    public @NotNull String getAuthUri() {

        final var currentState = getState();
        if (currentState instanceof final AwaitingAuthCode awaitingAuthCode) {
            return awaitingAuthCode.getUserUri();
        } else {
            throw new OAuth2FlowWrongStateException(currentState.getClass()
                                                                .getSimpleName(), "AwaitingAuthCode");

        }

    }

    /**
     * Starts an http server on the loopback interface and a random port to receive the authorization redirect as
     * described in <a href="https://www.rfc-editor.org/info/rfc8252/#section-7.3">RFC8252 Section 7.3</a>.
     * To get the URL the user has to open for signing in, call the {@link #getAuthUri()} method.
     *
     * @return the instance this was called on
     * @see <a href="https://www.rfc-editor.org/info/rfc8252/#section-7.3">RFC8252 Section 7.3</a>
     */
    @Override
    @Contract("-> this")
    public @NotNull OAuth2AuthCodeFlow startFlow() {

        return startFlow(0);
    }

    /**
     * Requests an OAuth2 access token using the previously acquired authorization code and PKCE verifier, as described in
     * <a href="https://www.rfc-editor.org/info/rfc6749/#section-4.1.3">RFC6749 Section 4.1.3</a> and
     * <a href="https://www.rfc-editor.org/info/rfc7636/#section-4.5">RFC7636 Section 4.5</a>.
     *
     * @return the instance this was called on
     * @see <a href="https://www.rfc-editor.org/info/rfc6749/#section-4.1.3">RFC6749 Section 4.1.3</a>
     * @see <a href="https://www.rfc-editor.org/info/rfc7636/#section-4.5">RFC7636 Section 4.5</a>
     */
    @Override
    @Contract("-> this")
    public @NotNull OAuth2AuthCodeFlow requestAccessToken() {

        boolean waited = false;

        if (getState() instanceof final AwaitingAuthCode awaitingAuthCode) {

            try {
                awaitingAuthCode.waitUntilFinished();
                waited = true;
            } catch (final InterruptedException e) {
                Thread.currentThread()
                      .interrupt();
                throw new OAuth2FlowInterruptedException("Interrupted while waiting for the authorization", e);
            }
        }

        synchronized (lock) {

            if (waited && getState() instanceof Initial initial) {
                if (initial.error() instanceof OAuth2ErrorResponse errorResponse) {
                    throw new OAuth2FlowInterruptedException("Authorization failed: " + errorResponse.errorDescription());
                }
                throw new OAuth2FlowInterruptedException("Authorization timed out or was cancelled");
            }

            if (getState() instanceof AuthCodePresent(final String authCode, final String redirectUri, final String codeVerifier)) {

                final String body = HttpFormBodyBuilder.newBuilder()
                                                       .addFormData("grant_type", "authorization_code")
                                                       .addFormData("code", authCode)
                                                       .addFormData("redirect_uri", redirectUri)
                                                       .addFormData("client_id", configuration.clientID())
                                                       .addFormData("code_verifier", codeVerifier)
                                                       .build();

                final HttpRequest request = requestBuilder(URI.create(this.configuration
                                                                                        .endpoint()
                                                                                        .getTokenEndpoint()), this.configuration).header("Content-Type", "application/x-www-form-urlencoded")
                                                                                                                                 .method("POST", HttpRequest.BodyPublishers.ofString(body))
                                                                                                                                 .build();

                try {

                    final OAuth2TokenResponse tokenResponse = CoreUtil.requestToken(configuration.advancedConfiguration()
                                                                                                 .httpClient(), request, objectMapper);

                    final OAuth2AccessToken accessToken = createAccessToken(tokenResponse);
                    final Optional<AuthCodeFlowState> refreshTokenPresent = createRefreshToken(tokenResponse).<AuthCodeFlowState>map(r -> new RefreshTokenPresent(r, accessToken, tokenResponse.scope()));
                    final AuthCodeFlowState newState = refreshTokenPresent.orElseGet(() -> new AccessTokenPresent(accessToken));

                    transitionTo(newState);

                    return this;
                } catch (final IOException e) {
                    transitionTo(new Initial());
                    throw new UncheckedIOException(e);
                } catch (final InterruptedException e) {
                    transitionTo(new Initial());
                    Thread.currentThread()
                          .interrupt();
                    throw new OAuth2FlowInterruptedException("Interrupted while requesting the access token", e);
                } catch (final OAuth2RequestException e) {
                    transitionTo(new Initial());
                    throw e;
                }

            } else {
                throw new OAuth2FlowWrongStateException(getState().getClass()
                                                                  .getSimpleName(), "AuthCodePresent");
            }
        }
    }

    /**
     * Refreshes the OAuth2 access token using the stored refresh token, as described in
     * <a href="https://www.rfc-editor.org/info/rfc6749/#section-6">RFC6749 Section 6</a>.
     *
     * @return the instance this was called on
     * @see <a href="https://www.rfc-editor.org/info/rfc6749/#section-6">RFC6749 Section 6</a>
     */
    @Override
    @Contract("-> this")
    public @NotNull OAuth2AuthCodeFlow refreshAccessToken() {

        synchronized (lock) {
            if (getState() instanceof final RefreshTokenPresent refreshTokenPresent) {

                final HttpRequest request = PubClientUtil.prepareRefreshRequest(refreshTokenPresent, configuration);
                try {
                    final OAuth2TokenResponse tokenResponse = CoreUtil.requestToken(configuration.advancedConfiguration()
                                                                                                 .httpClient(), request, objectMapper);


                    // the server may rotate the refresh token; if it does not, the current one stays valid
                    final OAuth2RefreshToken refreshToken = CoreUtil.createRefreshToken(tokenResponse)
                                                                    .orElse(refreshTokenPresent.refreshToken());

                    // an omitted scope means the grant is identical to the scope requested, which was the previously granted one
                    final String grantedScope = tokenResponse.scope() != null ? tokenResponse.scope() : refreshTokenPresent.grantedScope();

                    transitionTo(new RefreshTokenPresent(refreshToken, CoreUtil.createAccessToken(tokenResponse), grantedScope));

                } catch (final IOException e) {
                    throw new UncheckedIOException(e);
                } catch (final InterruptedException e) {
                    Thread.currentThread()
                          .interrupt();
                    throw new OAuth2FlowInterruptedException("Interrupted while refreshing the access token", e);
                } catch (final OAuth2RequestException e) {
                    transitionTo(new Initial());
                    throw e;
                }


            } else {
                throw new OAuth2FlowWrongStateException(getState().getClass()
                                                                  .getSimpleName(), "RefreshTokenPresent");
            }
        }
        return this;
    }

    @Override
    @Contract(pure = true)
    public @NotNull OAuth2AccessToken getAccessToken() {

        final var currentState = getState();
        if (currentState instanceof final AuthorizedState authorizedState) {
            return authorizedState.getAccessToken();
        } else {
            throw new OAuth2FlowWrongStateException(currentState.getClass()
                                                                .getSimpleName(), "AuthorizedState");
        }

    }


    @Override
    public @NotNull OAuth2AccessToken getValidAccessToken() {

        final var currentState = getState();
        if (currentState instanceof AwaitingAuthCode || currentState instanceof AuthCodePresent) {
            return requestAccessToken().getAccessToken();
        }

        return super.getValidAccessToken();
    }

    /**
     * Starts an http server on the loopback interface and a specified port to receive the authorization redirect as
     * described in <a href="https://www.rfc-editor.org/info/rfc8252/#section-7.3">RFC8252 Section 7.3</a>.
     * To get the URL the user has to open for signing in, call the {@link #getAuthUri()} method.
     *
     * @param port the port to start the http server on
     * @return the instance this was called on
     * @see <a href="https://www.rfc-editor.org/info/rfc8252/#section-7.3">RFC8252 Section 7.3</a>
     */
    @Contract("_ -> this")
    public @NotNull OAuth2AuthCodeFlow startFlow(@Range(from = 0, to = 65535) final int port) {

        synchronized (lock) {

            if (!(getState() instanceof Initial)) {
                throw new OAuth2FlowWrongStateException(getState().getClass()
                                                                  .getSimpleName(), "Initial");
            }

            final HttpServer server;

            try {
                server = CoreUtil.createHttpServer(port);
            } catch (final IOException e) {
                throw new UncheckedIOException(e);
            }

            final var redirectUri = buildRedirectUri(server.getAddress());
            final var codeVerifier = PKCE.generateCodeVerifier(32);
            final var stateParam = CoreUtil.generateRandomString(32);
            final var userUri = buildUrl(redirectUri, codeVerifier, stateParam);

            server.createContext("/oauth2/redirect", this::redirectExchangeHandler);
            server.start();
            transitionWithTimeout(new AwaitingAuthCode(server, redirectUri, stateParam, codeVerifier, userUri), configuration.authTimeout(), new Initial());

            return this;
        }
    }

    private String buildRedirectUri(final InetSocketAddress address) {

        return "http://" + address.getAddress()
                                  .getHostAddress() + ":" + address.getPort() + "/oauth2/redirect";
    }

    private String buildUrl(final String redirectUri, final String codeVerifier, final String stateParam) {

        final UrlUtils.Builder builder = UrlUtils.Builder.withBasePath(this.configuration.endpoint()
                                                                                         .getAuthorizationEndpoint())
                                                         .addQueryParameter("response_type", "code")
                                                         .addQueryParameter("client_id", this.configuration.clientID())
                                                         .addQueryParameter("redirect_uri", redirectUri)
                                                         .addNullableQueryParameter("scope", this.configuration.scope())
                                                         .addQueryParameter("state", stateParam)
                                                         .addQueryParameter("code_challenge", this.configuration.pkce()
                                                                                                                .generateCodeChallenge(codeVerifier))
                                                         .addQueryParameter("code_challenge_method", this.configuration.pkce()
                                                                                                                       .getCodeChallengeMethod());

        return builder.build();
    }

    private void redirectExchangeHandler(final HttpExchange exchange) throws IOException {

        if (!"GET".equals(exchange.getRequestMethod())) {
            CoreUtil.sendResponse(exchange, 405, "Method not allowed. You can now close this window.");
            return;
        }
        synchronized (lock) {
            if (getState() instanceof final AwaitingAuthCode awaitingAuthCode) {

                if (!URI.create(awaitingAuthCode.getRedirectUri())
                        .getPath()
                        .equals(exchange.getRequestURI()
                                        .getPath())) {
                    CoreUtil.sendResponse(exchange, 400, "Path not allowed. You can now close this window.");
                    return;
                }
                final String code = UrlUtils.getQueryParameter(exchange, "code");
                final String stateParam = UrlUtils.getQueryParameter(exchange, "state");

                if (stateParam == null || !MessageDigest.isEqual(awaitingAuthCode.getStateParam()
                                                                                 .getBytes(StandardCharsets.UTF_8), stateParam.getBytes(StandardCharsets.UTF_8))) {
                    CoreUtil.sendResponse(exchange, 400, "State mismatch. This might be a CSRF attack. You can now close this window.");
                } else if (code != null && !code.isBlank()) {
                    CoreUtil.sendResponse(exchange, 200, "Authentication successful. You can now close this window.");
                    transitionTo(new AuthCodePresent(code, awaitingAuthCode.getRedirectUri(), awaitingAuthCode.getCodeVerifier()));
                } else {
                    final String error = UrlUtils.getQueryParameter(exchange, "error");
                    OAuth2ErrorResponse errorResponse = null; // TODO make cleaner
                    if (error != null && !error.isBlank()) {
                        final String errorDescription = UrlUtils.getQueryParameter(exchange, "error_description");
                        final String errorUri = UrlUtils.getQueryParameter(exchange, "error_uri");
                        errorResponse = new OAuth2ErrorResponse(OAuth2ErrorCode.fromString(error), errorDescription, errorUri);
                        CoreUtil.sendResponse(exchange, 400, "Authentication failed: \"" + error + "\". You can now close this window.");
                    } else {
                        CoreUtil.sendResponse(exchange, 400, "An error occurred, the redirect doesn't contain an authorization code. You can now close this window.");
                    }
                    transitionTo(new Initial(errorResponse));
                }

            } else {
                CoreUtil.sendResponse(exchange, 500, "The current state is not AwaitingAuthCode. You can now close this window.");
            }
        }
    }

    @Override
    public void reset() {

        synchronized (lock) {
            transitionTo(new Initial());
        }
    }


}
