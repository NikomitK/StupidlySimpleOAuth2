package net.nikomitk.ssoauth2.dto;

import lombok.NonNull;
import net.nikomitk.ssoauth2.tokens.RawToken;

import java.util.Optional;

/**
 * An OAuth2 refresh token (type {@code refresh_token}).
 * The authorization server does not tell the client when a refresh token expires, so it is a plain {@link net.nikomitk.ssoauth2.tokens.Token}
 * and not an {@link net.nikomitk.ssoauth2.tokens.ExpiringToken}.
 *
 * @see <a href="https://www.rfc-editor.org/info/rfc6749/#section-1.5">RFC6749 Section 1.5</a>
 */
public class OAuth2RefreshToken extends RawToken {

    private static final String TYPE = "refresh_token";

    /**
     * Creates a refresh token.
     *
     * @param value the refresh token as issued by the authorization server
     */
    public OAuth2RefreshToken(@NonNull String value) {

        super(TYPE, value);
    }

    @Override
    public String toString() {

        return "OAuth2RefreshToken [super=" + super.toString() + "]";
    }

    /**
     * Returns {@code refresh_token}, the token type hint defined for refresh tokens in
     * <a href="https://www.rfc-editor.org/info/rfc7009/#section-2.1">RFC7009 Section 2.1</a>.
     *
     * @return the token type hint
     */
    @Override
    public Optional<String> tokenTypeHint() {

        return Optional.of(TYPE);
    }

}
