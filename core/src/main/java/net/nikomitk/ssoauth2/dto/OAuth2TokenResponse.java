package net.nikomitk.ssoauth2.dto;

import com.fasterxml.jackson.annotation.JsonIgnore;
import com.fasterxml.jackson.annotation.JsonProperty;
import lombok.NonNull;
import org.jetbrains.annotations.NotNull;
import org.jetbrains.annotations.Nullable;

import java.time.Instant;

/**
 * Class used to represent the JSON response from an OAuth Authorization Server for the "AccessTokenResponse" described in
 * <a href="https://www.rfc-editor.org/info/rfc6749/#section-4.1.4">Section 4.1.4</a> and
 * <a href="https://www.rfc-editor.org/info/rfc6749/#section-5.1">Section 5.1</a> of RFC6749.
 *
 * @param accessToken  the access token issued by the authorization server
 * @param tokenType    the type of the token issued
 * @param expiresIn    the lifetime in seconds of the access token, {@code null} if the server omitted it (see {@link net.nikomitk.ssoauth2.util.CoreUtil#createAccessToken})
 * @param refreshToken the refresh token, which can be used to obtain new access tokens
 * @param receivedAt   the instant when the token response was received
 * @see <a href="https://www.rfc-editor.org/info/rfc6749/#section-5.1">RFC6749 Section 5.1</a>
 */
public record OAuth2TokenResponse(

        @JsonProperty("access_token") @NonNull String accessToken,
        @JsonProperty("token_type") @NonNull String tokenType,
        @JsonProperty("expires_in") @Nullable Integer expiresIn,
        @JsonProperty("refresh_token") @Nullable String refreshToken,
        @JsonProperty("scope") @Nullable String scope,
        // set when Jackson creates the instance, i.e. when the response is parsed
        @JsonIgnore @NotNull Instant receivedAt) {

    /**
     * Compact constructor that defaults {@code receivedAt} to {@link Instant#now()} when null.
     */
    public OAuth2TokenResponse {

        if (receivedAt == null) {
            receivedAt = Instant.now();
        }
    }

    /**
     * Creates a new OAuth2TokenResponse with {@code receivedAt} set to {@link Instant#now()}.
     *
     * @param accessToken  the access token issued by the authorization server
     * @param tokenType    the type of the token issued
     * @param expiresIn    the lifetime in seconds of the access token, {@code null} if the server omitted it
     * @param refreshToken the refresh token, which can be used to obtain new access tokens
     */
    public OAuth2TokenResponse(@NonNull String accessToken, @NonNull String tokenType, @Nullable Integer expiresIn, @Nullable String refreshToken, @Nullable String scope) {

        this(accessToken, tokenType, expiresIn, refreshToken, scope, Instant.now());
    }

}
