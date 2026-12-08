package net.nikomitk.ssoauth2.pubclient.userpasswordflow;

import lombok.NonNull;
import net.nikomitk.ssoauth2.configuration.OAuth2FlowConfiguration;
import net.nikomitk.ssoauth2.dto.OAuth2Endpoint;
import net.nikomitk.ssoauth2.dto.OAuth2TokenResponse;
import net.nikomitk.ssoauth2.exception.OAuth2FlowInterruptedException;
import net.nikomitk.ssoauth2.exception.OAuth2FlowWrongStateException;
import net.nikomitk.ssoauth2.exception.StandardValidationException;
import net.nikomitk.ssoauth2.flows.OAuth2FlowBase;
import net.nikomitk.ssoauth2.flows.types.OAuth2Flow;
import net.nikomitk.ssoauth2.tokens.OAuth2AccessToken;
import net.nikomitk.ssoauth2.util.CoreUtil;
import net.nikomitk.ssoauth2.util.HttpFormBodyBuilder;
import org.jetbrains.annotations.Contract;
import org.jetbrains.annotations.NotNull;
import org.jetbrains.annotations.Nullable;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.URI;
import java.net.http.HttpRequest;

import static net.nikomitk.ssoauth2.util.CoreUtil.createAccessToken;
import static net.nikomitk.ssoauth2.util.CoreUtil.requestBuilder;

/**
 * Class encapsulating authorization using the Resource Owner Password Credentials Grant described in
 * <a href="https://www.rfc-editor.org/info/rfc6749/#section-4.3">Section 4.3 of RFC6749</a>.
 *
 * @see <a href="https://www.rfc-editor.org/info/rfc6749/#section-4.3">RFC6749 Section 4.3</a>
 * @see <a href="https://www.rfc-editor.org/info/rfc9700/#section-2.4">RFC9700 Section 2.4</a>
 * @deprecated The Resource Owner Password Credentials grant <a href="https://www.rfc-editor.org/info/rfc9700/#section-2.4">MUST NOT be used</a>
 *             according to RFC9700 Section 2.4 because it exposes user credentials to the client.
 *             It is still included in this library (and not marked for removal) for testing purposes and because some
 *             OAuth2 Authorization Server implementations (e.g. <a href="https://docs.goauthentik.io/add-secure-apps/providers/oauth2/machine_to_machine/">Authentik</a>)
 *             change the security assumptions by only allowing scoped app passwords/tokens.
 */
@SuppressWarnings("unused")
@Deprecated(forRemoval = false)
public class OAuth2UserPasswordFlow extends OAuth2FlowBase {

    private final OAuth2FlowConfiguration configuration;
    private final String username;
    private final String password;
    private HttpRequest httpRequest;
    private OAuth2AccessToken lastOAuth2TokenResponse;

    /**
     * Creates an instance of the OAuth2 <a href="https://www.rfc-editor.org/info/rfc6749/#section-4.3">Resource Owner Password Credentials flow</a> with default settings. The authorization server metadata is queried from the
     * given well-known endpoint, which must use HTTPS. This <a href="https://www.rfc-editor.org/info/rfc9700/#section-2.4">should not be used</a> for production purposes.
     * It is still implemented here for testing purposes and because some OAuth2 Authorization Server implementations (e.g. <a href="https://docs.goauthentik.io/add-secure-apps/providers/oauth2/machine_to_machine/">Authentik</a>) change the security assumptions by only allowing app passwords.
     *
     * @param wellKnownEndpoint the well-known-endpoint of your OAuth2 provider. Usually ends with /
     *                          .well-known/openid-configuration
     * @param clientID          the OAuth2 clientID of your public OAuth2 client
     * @param username          the username to use
     * @param password          the password to use
     * @param scope             space separated strings, which should be requested from the OAuth2 provider. Example:
     *                          "string1 string2 string3"
     */
    public OAuth2UserPasswordFlow(@NonNull final String wellKnownEndpoint, @NonNull final String clientID, @NonNull final String username, @NonNull final String password, @Nullable final String scope) {

        this(CoreUtil.queryWellKnownEndpoint(wellKnownEndpoint), clientID, username, password, scope);
    }

    /**
     * Creates an instance of the OAuth2 <a href="https://www.rfc-editor.org/info/rfc6749/#section-4.3">Resource Owner Password Credentials flow</a> with default settings, using already known authorization server metadata. This <a href="https://www.rfc-editor.org/info/rfc9700/#section-2.4">should not be used</a> for production purposes.
     * It is still implemented here for testing purposes and because some OAuth2 Authorization Server implementations (e.g. <a href="https://docs.goauthentik.io/add-secure-apps/providers/oauth2/machine_to_machine/">Authentik</a>) change the security assumptions by only allowing app passwords.
     *
     * @param endpoint the metadata of your OAuth2 provider
     * @param clientID the OAuth2 clientID of your public OAuth2 client
     * @param username the username to use
     * @param password the password to use
     * @param scope    space separated strings, which should be requested from the OAuth2 provider. Example:
     *                 "string1 string2 string3"
     */
    public OAuth2UserPasswordFlow(@NonNull final OAuth2Endpoint endpoint, @NonNull final String clientID, @NonNull final String username, @NonNull final String password, @Nullable final String scope) {

        this(OAuth2FlowConfiguration.builder()
                                    .endpoint(endpoint)
                                    .clientID(clientID)
                                    .scope(scope)
                                    .build(), username, password);
    }

    /**
     * Creates an instance of the OAuth2 <a href="https://www.rfc-editor.org/info/rfc6749/#section-4.3">Resource Owner Password Credentials flow</a>. This <a href="https://www.rfc-editor.org/info/rfc9700/#section-2.4">should not be used</a> for production purposes.
     * It is still implemented here for testing purposes and because some OAuth2 Authorization Server implementations (e.g. <a href="https://docs.goauthentik.io/add-secure-apps/providers/oauth2/machine_to_machine/">Authentik</a>) change the security assumptions by only allowing app passwords.
     *
     * @param configuration an initialized configuration object
     * @param username      the username to use
     * @param password      the password to use
     */
    public OAuth2UserPasswordFlow(@NonNull final OAuth2FlowConfiguration configuration, @NonNull final String username, @NonNull final String password) {

        super(new Object(), configuration);
        this.configuration = configuration;
        this.username = username;
        this.password = password;
    }

    /**
     * Prepares the HTTP request for the Resource Owner Password Credentials Grant access token request as described in
     * <a href="https://www.rfc-editor.org/info/rfc6749/#section-4.3.2">RFC6749 Section 4.3.2</a>.
     * <p>
     * The request carries the resource owner's password, which
     * <a href="https://www.rfc-editor.org/info/rfc6749/#section-10.8">MUST NOT be transmitted in the clear</a>
     * according to RFC6749 Section 10.8. Therefore, the token endpoint has to use HTTPS, unless plain HTTP is explicitly
     * allowed via {@link net.nikomitk.ssoauth2.configuration.OAuth2FlowAdvancedConfiguration#allowPlainHttp()}.
     * The scheme is checked before the request is built, so no request is sent to a rejected endpoint.
     *
     * @return this flow instance in order to enable chained calls
     * @throws StandardValidationException if the token endpoint does not use HTTPS and plain HTTP is not allowed
     * @see <a href="https://www.rfc-editor.org/info/rfc6749/#section-4.3.2">RFC6749 Section 4.3.2</a>
     * @see <a href="https://www.rfc-editor.org/info/rfc6749/#section-10.8">RFC6749 Section 10.8</a>
     */
    @Override
    @Contract("-> this")
    public @NotNull OAuth2UserPasswordFlow startFlow() {

        if (!configuration.advancedConfiguration()
                          .allowPlainHttp() && !CoreUtil.isUriHttps(configuration.endpoint()
                                                                                 .getTokenEndpoint())) {
            throw new StandardValidationException(6749, "https://www.rfc-editor.org/info/rfc6749/#section-10.8", "The token endpoint must use HTTPS, because the resource owner's credentials must not be transmitted in the clear, but was: " + configuration.endpoint()
                                                                                                                                                                                                                                                              .getTokenEndpoint());
        }

        final String body = HttpFormBodyBuilder
                                               .newBuilder()
                                               .addFormData("grant_type", "password")
                                               .addFormData("username", this.username)
                                               .addFormData("password", this.password)
                                               .addNullableFormData("scope", this.configuration.scope())
                                               .addFormData("client_id", this.configuration.clientID())
                                               .build();

        this.httpRequest = requestBuilder(URI.create(configuration.endpoint()
                                                                  .getTokenEndpoint()))
                                                                                       .header("Content-Type", "application/x-www-form-urlencoded")
                                                                                       .method("POST", HttpRequest.BodyPublishers.ofString(body))
                                                                                       .build();

        return this;
    }

    /**
     * Requests an access token from the token endpoint using the Resource Owner Password Credentials Grant as described in
     * <a href="https://www.rfc-editor.org/info/rfc6749/#section-4.3.2">RFC6749 Section 4.3.2</a>.
     * If {@link #startFlow()} has not been called yet, it is called first and applies the same HTTPS requirement.
     *
     * @return this flow instance in order to enable chained calls
     * @throws StandardValidationException if the token endpoint does not use HTTPS and plain HTTP is not allowed
     * @see <a href="https://www.rfc-editor.org/info/rfc6749/#section-4.3.2">RFC6749 Section 4.3.2</a>
     * @see <a href="https://www.rfc-editor.org/info/rfc6749/#section-10.8">RFC6749 Section 10.8</a>
     */
    @Override
    @Contract("-> this")
    public @NotNull OAuth2UserPasswordFlow requestAccessToken() {

        if (this.httpRequest == null) {
            startFlow();
        }
        try {
            final OAuth2TokenResponse tokenResponse = CoreUtil.requestToken(this.configuration.advancedConfiguration()
                                                                                              .httpClient(), this.httpRequest, objectMapper);
            lastOAuth2TokenResponse = createAccessToken(tokenResponse);
        } catch (final IOException e) {
            throw new UncheckedIOException(e);
        } catch (final InterruptedException e) {
            Thread.currentThread()
                  .interrupt();
            throw new OAuth2FlowInterruptedException("Interrupted while requesting the access token", e);
        }
        return this;
    }

    @Override
    @Contract("-> this")
    public @NotNull OAuth2Flow refreshAccessToken() {

        return this.requestAccessToken();
    }

    @Override
    @Contract(pure = true)
    public @NotNull OAuth2AccessToken getAccessToken() {

        if (lastOAuth2TokenResponse == null) {
            throw new OAuth2FlowWrongStateException();
        }
        return lastOAuth2TokenResponse;
    }

}
