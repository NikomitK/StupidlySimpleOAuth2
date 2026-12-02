package net.nikomitk.ssoauth2.states;

import org.jetbrains.annotations.Contract;
import org.jetbrains.annotations.NotNull;

import net.nikomitk.ssoauth2.tokens.OAuth2RefreshToken;

/**
 * Interface representing a state in the OAuth2 flow where a refresh token is available. This state allows retrieval of the refresh token.
 */
public interface RefreshableState extends AuthorizedState {

    /**
     * Retrieves the refresh token associated with this refreshable state.
     *
     * @return the refresh token.
     */
    @Contract(pure = true)
    @NotNull
    OAuth2RefreshToken refreshToken();

}
