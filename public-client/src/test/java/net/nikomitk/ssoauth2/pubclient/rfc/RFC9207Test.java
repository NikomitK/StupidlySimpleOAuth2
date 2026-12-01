package net.nikomitk.ssoauth2.pubclient.rfc;

import net.nikomitk.ssoauth2.security.PKCE;
import net.nikomitk.ssoauth2.util.CoreUtil;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * RFC 9207 – OAuth 2.0 Authorization Server Issuer Identification
 * <p>
 * The authorization server explicitly advertises issuer identification.
 * <p>
 * Covered:
 * <ul>
 * <li>§2.4: validating the issuer identifier</li>
 * <li>§3: authorization server metadata</li>
 * </ul>
 */
class RFC9207Test extends AuthorizationFlowFixture {

    private Map<String, String> startWithIssuerIdentification() throws Exception {

        final String issuer = server.url("/tenant")
                                    .toString();
        reply("""
                {"issuer":"%s","authorization_endpoint":"%s","token_endpoint":"%s","response_types_supported":["code"],
                 "authorization_response_iss_parameter_supported":true}
                """.formatted(issuer, server.url("/authorize"), server.url("/token")));
        final var endpoint = CoreUtil.queryWellKnownEndpoint(client, server.url("/.well-known/oauth-authorization-server/tenant")
                                                                           .toString(), CoreUtil.createObjectMapper());
        nextRequest();
        return start(endpoint, PKCE.S256);
    }

    /** RFC 9207 §2.4 */
    @ParameterizedTest
    @ValueSource(strings = {"", "&iss=https%3A%2F%2Fother.example"})
    void onlyExchangesCodesFromTheAdvertisedIssuer(final String issuerParameter) throws Exception {

        final var request = startWithIssuerIdentification();
        callback(request.get("redirect_uri"), "code=sample&state=" + request.get("state") + issuerParameter);
        reply(TOKEN_RESPONSE);
        assertThrows(RuntimeException.class, flow::requestAccessToken);
        assertEquals(1, server.getRequestCount(), "Only the metadata request should reach the server");
    }

    /** RFC 9207 §2.4 */
    @Test
    void acceptsTheExactAdvertisedIssuer() throws Exception {

        final var request = startWithIssuerIdentification();
        final String issuer = URLEncoder.encode(server.url("/tenant")
                                                      .toString(), StandardCharsets.UTF_8);
        callback(request.get("redirect_uri"), "code=sample&state=" + request.get("state") + "&iss=" + issuer);
        reply(TOKEN_RESPONSE);
        flow.requestAccessToken();
        assertEquals("/token", nextRequest().getTarget());
    }

}
