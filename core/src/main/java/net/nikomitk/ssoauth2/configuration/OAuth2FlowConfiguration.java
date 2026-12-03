package net.nikomitk.ssoauth2.configuration;

import lombok.Builder;
import lombok.Getter;
import lombok.NonNull;
import lombok.experimental.Accessors;
import lombok.experimental.SuperBuilder;
import net.nikomitk.ssoauth2.dto.OAuth2Endpoint;
import org.jetbrains.annotations.Nullable;


/**
 * Base configuration class for OAuth2 flows, holding common settings such as endpoint metadata, client ID and scope.
 * Less commonly needed settings, such as the HTTP client, are available through {@link #advancedConfiguration()}.
 */
@Accessors(fluent = true)
@Getter
@SuperBuilder
public class OAuth2FlowConfiguration {

    /**
     * The metadata of the authorization server, containing the endpoints used by the flow.
     */
    @NonNull
    private final OAuth2Endpoint endpoint;
    /**
     * The client identifier registered with the authorization server.
     */
    @NonNull
    private final String clientID;
    /**
     * The space-separated scopes to request, or {@code null} to not send a scope.
     */
    @Nullable
    private final String scope;

    /**
     * Advanced settings such as the HTTP client, {@code User-Agent} and HTTP timeout.
     * <p>
     * Defaults to an {@link OAuth2FlowAdvancedConfiguration} with all default values.
     */
    @NonNull
    @Builder.Default
    private final OAuth2FlowAdvancedConfiguration advancedConfiguration = OAuth2FlowAdvancedConfiguration.builder()
                                                                                                         .build();

}