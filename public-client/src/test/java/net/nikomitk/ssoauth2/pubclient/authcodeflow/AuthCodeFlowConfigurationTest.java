package net.nikomitk.ssoauth2.pubclient.authcodeflow;

import net.nikomitk.ssoauth2.configuration.OAuth2FlowAdvancedConfiguration;
import net.nikomitk.ssoauth2.dto.OAuth2Endpoint;
import net.nikomitk.ssoauth2.security.PKCE;
import org.junit.jupiter.api.Test;

import java.time.Duration;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

class AuthCodeFlowConfigurationTest {

    private static final OAuth2Endpoint ENDPOINT = new OAuth2Endpoint("https://issuer.example", "https://issuer.example/authorize", "https://issuer.example/token", null, null, null, null, null, null, null, null, null, null);

    @Test
    void builderRejectsMissingRequiredValues() {

        assertThrows(NullPointerException.class, () -> AuthCodeFlowConfiguration.builder()
                                                                                .endpoint(ENDPOINT)
                                                                                .scope("openid")
                                                                                .pkce(PKCE.S256)
                                                                                .build());
        assertThrows(NullPointerException.class, () -> AuthCodeFlowConfiguration.builder()
                                                                                .endpoint(ENDPOINT)
                                                                                .clientID("client-id")
                                                                                .scope("openid")
                                                                                .build());
        assertThrows(NullPointerException.class, () -> AuthCodeFlowConfiguration.builder()
                                                                                .clientID("client-id")
                                                                                .pkce(PKCE.S256)
                                                                                .build());
    }

    @Test
    void builderAppliesDefaultsForOptionalValues() {

        final var config = AuthCodeFlowConfiguration.builder()
                                                    .endpoint(ENDPOINT)
                                                    .clientID("client-id")
                                                    .pkce(PKCE.S256)
                                                    .build();

        assertEquals(Duration.ofSeconds(120), config.authTimeout());
        assertNotNull(config.advancedConfiguration());
        assertEquals(null, config.scope());
    }

    @Test
    void builderKeepsTheGivenAdvancedConfiguration() {

        final var advanced = OAuth2FlowAdvancedConfiguration.builder()
                                                            .userAgent("custom-agent/1.0")
                                                            .build();

        final var config = AuthCodeFlowConfiguration.builder()
                                                    .endpoint(ENDPOINT)
                                                    .clientID("client-id")
                                                    .pkce(PKCE.S256)
                                                    .advancedConfiguration(advanced)
                                                    .build();

        assertEquals(advanced, config.advancedConfiguration());
    }

}
