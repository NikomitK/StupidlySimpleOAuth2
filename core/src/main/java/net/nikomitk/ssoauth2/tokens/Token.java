package net.nikomitk.ssoauth2.tokens;

import org.jetbrains.annotations.NotNull;

import java.util.Optional;

/**
 * A token issued by an authorization server, identified by a type name (e.g. {@code access_token}, {@code refresh_token}, {@code id_token}).
 * Tokens that carry a known expiry additionally implement {@link ExpiringToken}.
 * <p>
 * Clients must treat tokens as opaque unless the token's role defines a format (as the ID token does).
 * Use {@link #asJwt()} only to inspect a token that happens to be a JWT, never to make trust decisions.
 *
 * @see <a href="https://www.rfc-editor.org/info/rfc6749/#section-1.4">RFC6749 Section 1.4</a>
 */
public interface Token {

    /**
     * Returns the type name of this token.
     * The name is a stable identifier that is also used to persist the token, so it must not depend on Java class names.
     * It is independent of {@link #tokenTypeHint()}, which is what is sent to the authorization server on revocation.
     *
     * @return the token type name
     */
    @NotNull
    String type();

    /**
     * Returns the token exactly as issued by the authorization server.
     *
     * @return the raw token value
     */
    @NotNull
    String value();

    /**
     * Tries to decode this token as a JWT without verifying anything. The result is computed on every call and is never persisted.
     * The claims are <b>unverified</b> and must not be used for trust decisions.
     *
     * @return the decoded JWT, or empty if the value is not a readable JWS (e.g. an opaque token)
     * @see Jwt#parse(String, String)
     */
    default @NotNull Optional<Jwt> asJwt() {

        return Jwt.parse(type(), value());
    }

    /**
     * Returns the {@code token_type_hint} to send to the authorization server when revoking this token, as defined in
     * <a href="https://www.rfc-editor.org/info/rfc7009/#section-2.1">RFC7009 Section 2.1</a>.
     * The hint is optional and only helps the server find the token, so by default there is none.
     * Access and refresh tokens return {@code access_token} and {@code refresh_token}. Other token types must not
     * invent a value, because the server may reject hints it does not know.
     *
     * @return the token type hint, or empty if the token is to be revoked without a hint
     * @see <a href="https://www.rfc-editor.org/info/rfc7009/#section-2.1">RFC7009 Section 2.1</a>
     */
    default @NotNull Optional<String> tokenTypeHint() {

        return Optional.empty();
    }

}
