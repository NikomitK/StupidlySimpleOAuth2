package net.nikomitk.ssoauth2.pubclient;

import lombok.NonNull;
import lombok.experimental.UtilityClass;
import net.nikomitk.ssoauth2.configuration.OAuth2FlowConfiguration;
import net.nikomitk.ssoauth2.states.RefreshableState;
import net.nikomitk.ssoauth2.util.HttpFormBodyBuilder;
import org.jetbrains.annotations.Contract;
import org.jetbrains.annotations.NotNull;

import java.net.URI;
import java.net.http.HttpRequest;

import static net.nikomitk.ssoauth2.util.CoreUtil.requestBuilder;

/**
 * Utility class providing shared helpers for public OAuth2 client flows.
 */
@UtilityClass
public class PubClientUtil {

    /**
     * Builds an HTTP POST request to refresh an access token using a refresh token as described in
     * <a href="https://www.rfc-editor.org/info/rfc6749/#section-6">RFC6749 Section 6</a>.
     *
     * The request carries the state's refresh token and, if known, the scope that was granted to the client. The requested scope
     * <a href="https://www.rfc-editor.org/info/rfc6749/#section-6">MUST NOT include any scope not originally granted</a>, so the
     * configured scope is deliberately not used here. If the granted scope is unknown, {@code scope} is omitted, which the RFC
     * treats as equal to the original grant.
     *
     * @param refreshableState the state holding the refresh token to use and the granted scope
     * @param configuration    the flow configuration containing endpoint, client ID, and HTTP settings
     * @return the prepared {@link HttpRequest}
     * @see <a href="https://www.rfc-editor.org/info/rfc6749/#section-6">RFC6749 Section 6</a>
     */
    @Contract("_, _ -> new")
    public static @NotNull HttpRequest prepareRefreshRequest(@NonNull final RefreshableState refreshableState, @NonNull final OAuth2FlowConfiguration configuration) {

        final String body = HttpFormBodyBuilder.newBuilder()
                                               .addFormData("grant_type", "refresh_token")
                                               .addFormData("refresh_token", refreshableState.refreshToken()
                                                                                             .value())
                                               .addNullableFormData("scope", refreshableState.grantedScope())
                                               .addFormData("client_id", configuration.clientID())
                                               .build();

        return requestBuilder(URI.create(configuration.endpoint()
                                                      .getTokenEndpoint()), configuration)
                                                                                          .header("Content-Type", "application/x-www-form-urlencoded")
                                                                                          .method("POST", HttpRequest.BodyPublishers.ofString(body))
                                                                                          .build();
    }


}
