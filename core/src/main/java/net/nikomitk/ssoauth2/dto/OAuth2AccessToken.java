package net.nikomitk.ssoauth2.dto;

import lombok.NonNull;
import net.nikomitk.ssoauth2.tokens.ExpiringRawToken;

import java.time.Instant;
import java.util.Optional;

/**
 * An OAuth2 access token (type {@code access_token}) together with the instant at which it expires.
 *
 * @see <a href="https://www.rfc-editor.org/info/rfc6749/#section-1.4">RFC6749 Section 1.4</a>
 */
public class OAuth2AccessToken extends ExpiringRawToken {

    private static final String TYPE = "access_token";

    /**
     * Creates an access token.
     *
     * @param value     the access token as issued by the authorization server
     * @param expiresAt the instant at which the access token expires
     */
    public OAuth2AccessToken(@NonNull String value, @NonNull Instant expiresAt) {

        super(TYPE, value, expiresAt);
    }

    @Override
    public String toString() {

        return "OAuth2AccessToken [super=" + super.toString() + "]";
    }

    /**
     * Returns {@code access_token}, the token type hint defined for access tokens in
     * <a href="https://www.rfc-editor.org/info/rfc7009/#section-2.1">RFC7009 Section 2.1</a>.
     *
     * @return the token type hint
     */
    @Override
    public Optional<String> tokenTypeHint() {

        return Optional.of(TYPE);
    }

}
