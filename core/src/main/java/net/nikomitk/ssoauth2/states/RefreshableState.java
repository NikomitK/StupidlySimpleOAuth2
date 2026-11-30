package net.nikomitk.ssoauth2.states;

/**
 * Interface representing a state in the OAuth2 flow where a refresh token is available. This state allows retrieval of the refresh token.
 */
public interface RefreshableState extends AuthorizedState {

    /**
     * Retrieves the refresh token associated with this refreshable state.
     *
     * @return the refresh token.
     */
    String refreshToken();

}
