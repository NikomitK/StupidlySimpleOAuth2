package net.nikomitk.ssoauth2.configuration;

import lombok.Builder;
import lombok.Getter;
import lombok.NonNull;
import lombok.experimental.Accessors;
import net.nikomitk.ssoauth2.util.CoreUtil;

import java.net.http.HttpClient;
import java.time.Duration;

/**
 * Optional, advanced settings shared by all OAuth2 flows, such as the HTTP client, the {@code User-Agent} header and the HTTP request timeout.
 * <p>
 * These settings are kept apart from {@link OAuth2FlowConfiguration} so that the common configuration only contains what almost every
 * user needs. Every setting has a sensible default, so an instance created with {@code OAuth2FlowAdvancedConfiguration.builder().build()}
 * is ready to use. Pass a customized instance to the {@code advancedConfiguration(...)} method of a flow configuration builder.
 */
@Accessors(fluent = true)
@Getter
@Builder
public final class OAuth2FlowAdvancedConfiguration {

    /**
     * The HTTP client used for all requests towards the authorization server, such as the metadata, token and revocation requests.
     * <p>
     * Defaults to {@link CoreUtil#defaultHttpClient()}, which is shared by the whole library. Provide your own client to customize
     * proxy, TLS or redirect behavior. Note that {@link #httpTimeout()} is applied per request, independently of the connect timeout of
     * this client.
     */
    @Builder.Default
    @NonNull
    private final HttpClient httpClient = CoreUtil.defaultHttpClient();

    /**
     * The value of the {@code User-Agent} header sent with every request towards the authorization server.
     * <p>
     * Defaults to {@link CoreUtil#DEFAULT_USER_AGENT}.
     */
    @Builder.Default
    @NonNull
    private final String userAgent = CoreUtil.DEFAULT_USER_AGENT;

    /**
     * The timeout applied to each HTTP request towards the authorization server, until the response headers have been received.
     * <p>
     * Defaults to {@link CoreUtil#DEFAULT_HTTP_TIMEOUT}.
     */
    @Builder.Default
    @NonNull
    private final Duration httpTimeout = CoreUtil.DEFAULT_HTTP_TIMEOUT;

}
