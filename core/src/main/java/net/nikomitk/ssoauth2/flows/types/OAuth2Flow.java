package net.nikomitk.ssoauth2.flows.types;

import org.jetbrains.annotations.Contract;
import org.jetbrains.annotations.NotNull;

import net.nikomitk.ssoauth2.tokens.OAuth2AccessToken;

import java.time.Instant;

/**
 * Interface representing an OAuth2 flow. It defines the methods that any OAuth2 flow implementation must provide, including starting the flow, requesting and refreshing access tokens, and retrieving the current access token.
 */
public interface OAuth2Flow {

    /**
    * Initialize this Flow, in order to enable {@link OAuth2Flow#requestAccessToken}, {@link OAuth2Flow#refreshAccessToken()} and {@link OAuth2Flow#getAccessToken()}
    * @return this flow instance in order to enable chained calls
    */
    @Contract("-> this")
    @NotNull
    OAuth2Flow startFlow();

    /**
     * Make a call to the authorization server to get an access token
     * @return this flow instance in order to enable chained calls
     */
    @Contract("-> this")
    @NotNull
    OAuth2Flow requestAccessToken();

    /**
     * Refresh the access token if possible or just request a new one, as described in
     * <a href="https://www.rfc-editor.org/info/rfc6749/#section-6">RFC6749 Section 6</a>.
     *
     * @return this flow instance in order to enable chained calls
     * @see <a href="https://www.rfc-editor.org/info/rfc6749/#section-6">RFC6749 Section 6</a>
     */
    @Contract("-> this")
    @NotNull
    OAuth2Flow refreshAccessToken();


    /**
     * Get an {@link OAuth2AccessToken} with an {@link Instant} describing the end of validity
     * @return the last acquired OAuth2AccessToken
     */
    @Contract(pure = true)
    @NotNull
    OAuth2AccessToken getAccessToken();

    /**
     * Get a valid {@link OAuth2AccessToken} with an {@link Instant} describing the end of validity
     * @return the last acquired OAuth2AccessToken
     */
    @NotNull
    OAuth2AccessToken getValidAccessToken();

    /**
     * Revoke all tokens this flow holds, if the endpoint supports it and the flow is in a state with tokens,
     * as described in <a href="https://www.rfc-editor.org/info/rfc7009/#section-2">RFC7009 Section 2</a>.
     *
     * @return true if the tokens were revoked, false otherwise
     * @see <a href="https://www.rfc-editor.org/info/rfc7009/#section-2">RFC7009 Section 2</a>
     */
    boolean revokeTokens();

}
