package net.nikomitk.ssoauth2.pubclient.authcodeflow;

import lombok.Builder;
import lombok.Getter;
import lombok.NonNull;
import lombok.experimental.Accessors;
import lombok.experimental.SuperBuilder;
import net.nikomitk.ssoauth2.configuration.OAuth2FlowConfiguration;
import net.nikomitk.ssoauth2.security.PKCE;

import java.time.Duration;

/**
 * Configuration for the OAuth2 Authorization Code Flow, extending {@link OAuth2FlowConfiguration} with PKCE and authorization timeout settings.
 * <p>
 * Instances are created with {@link #builder()}. The configuration only holds values and never performs any I/O. To obtain the
 * {@link net.nikomitk.ssoauth2.dto.OAuth2Endpoint} from a well-known discovery URL, use
 * {@link net.nikomitk.ssoauth2.util.CoreUtil#queryWellKnownEndpoint(String, net.nikomitk.ssoauth2.configuration.OAuth2FlowAdvancedConfiguration)}.
 */
@Accessors(fluent = true)
@Getter
@SuperBuilder
public class AuthCodeFlowConfiguration extends OAuth2FlowConfiguration {

    /**
     * The {@link PKCE} code challenge method to use.
     */
    @NonNull
    private final PKCE pkce;
    /**
     * How long the flow waits for the user to complete the authorization before it is aborted. Defaults to 120 seconds.
     */
    @Builder.Default
    @NonNull
    private final Duration authTimeout = Duration.ofSeconds(120);

}
