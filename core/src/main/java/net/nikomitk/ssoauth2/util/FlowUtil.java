package net.nikomitk.ssoauth2.util;

import lombok.AllArgsConstructor;
import lombok.NonNull;
import lombok.Setter;
import net.nikomitk.ssoauth2.configuration.OAuth2FlowConfiguration;
import net.nikomitk.ssoauth2.dto.OAuth2TokenResponse;
import org.jetbrains.annotations.Contract;
import org.jetbrains.annotations.NotNull;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpRequest;

/**
 * Utility class providing shared helpers for OAuth2 flows.
 */
@AllArgsConstructor
public final class FlowUtil {

    @Setter
    private @NonNull OAuth2FlowConfiguration configuration;

    /**
     * Creates a request builder with the timeout and User-Agent from the given flow configuration.
     *
     * @param uri           the URI the request is sent to
     * @return a request builder to which the method, headers and body can be added
     */
    @Contract("_ -> new")
    public @NotNull HttpRequest.Builder requestBuilder(@NonNull final URI uri) {

        return CoreUtil.requestBuilder(uri, configuration.advancedConfiguration()
                                                         .httpTimeout(), configuration.advancedConfiguration()
                                                                                      .userAgent());
    }

    public @NotNull OAuth2TokenResponse requestToken(@NonNull final HttpRequest request) throws IOException, InterruptedException {

        return CoreUtil.requestToken(configuration.advancedConfiguration()
                                                  .httpClient(), request, configuration.advancedConfiguration()
                                                                                       .allowPlainHttp());
    }


}
