package net.nikomitk.ssoauth2.dto;

import com.fasterxml.jackson.annotation.JsonCreator;

import lombok.RequiredArgsConstructor;

import org.jetbrains.annotations.Contract;
import org.jetbrains.annotations.NotNull;
import org.jetbrains.annotations.Nullable;

/**
 * Enum representing standardized OAuth2 error codes from
 * <a href="https://www.rfc-editor.org/info/rfc6749/#section-5.2">RFC6749</a>,
 * <a href="https://www.rfc-editor.org/info/rfc7009/#section-2.2.1">RFC7009</a>, and
 * <a href="https://www.rfc-editor.org/info/rfc8628/#section-3.5">RFC8628</a>.
 */
@RequiredArgsConstructor
public enum OAuth2ErrorCode {

    /**
     * The request is missing a required parameter, includes an unsupported parameter value, repeats a parameter, or is otherwise malformed.
     */
    INVALID_REQUEST("invalid_request"),
    /**
     * Client authentication failed.
     */
    INVALID_CLIENT("invalid_client"),
    /**
     * The provided authorization grant or refresh token is invalid, expired, revoked, or does not match the redirection URI.
     */
    INVALID_GRANT("invalid_grant"),
    /**
     * The authenticated client is not authorized to use this authorization grant type.
     */
    UNAUTHORIZED_CLIENT("unauthorized_client"),
    /**
     * The authorization grant type is not supported by the authorization server.
     */
    UNSUPPORTED_GRANT_TYPE("unsupported_grant_type"),
    /**
     * The authorization server does not support obtaining an authorization code using this method.
     */
    UNSUPPORTED_RESPONSE_TYPE("unsupported_response_type"),
    /**
     * The requested scope is invalid, unknown, malformed, or exceeds the scope granted by the resource owner.
     */
    INVALID_SCOPE("invalid_scope"),
    /**
     * The resource owner or authorization server denied the request.
     */
    ACCESS_DENIED("access_denied"),
    /**
     * The authorization server encountered an unexpected condition that prevented it from fulfilling the request.
     */
    SERVER_ERROR("server_error"),
    /**
     * The authorization server is currently unable to handle the request due to a temporary overloading or maintenance.
     */
    TEMPORARILY_UNAVAILABLE("temporarily_unavailable"),

    /**
     * The authorization server does not support the revocation of the presented token type
     * (<a href="https://www.rfc-editor.org/info/rfc7009/#section-2.2.1">RFC7009 Section 2.2.1</a>).
     */
    UNSUPPORTED_TOKEN_TYPE("unsupported_token_type"),

    /**
     * The authorization request is still pending as the end user hasn't yet completed the user-interaction steps
     * (<a href="https://www.rfc-editor.org/info/rfc8628/#section-3.5">RFC8628 Section 3.5</a>).
     */
    AUTHORIZATION_PENDING("authorization_pending"),
    /**
     * Polling is occurring too frequently and the interval must be increased
     * (<a href="https://www.rfc-editor.org/info/rfc8628/#section-3.5">RFC8628 Section 3.5</a>).
     */
    SLOW_DOWN("slow_down"),
    /**
     * The {@code device_code} has expired and the device authorization session has concluded
     * (<a href="https://www.rfc-editor.org/info/rfc8628/#section-3.5">RFC8628 Section 3.5</a>).
     */
    EXPIRED_TOKEN("expired_token"),

    /**
     * Fallback value for error codes not defined in the standard OAuth2 RFCs.
     */
    NOT_STANDARDIZED_ERROR(null);

    /**
     * Resolves an {@link OAuth2ErrorCode} from its wire-format string representation, falling back to {@link #NOT_STANDARDIZED_ERROR} for unknown or blank values.
     *
     * @param value the error code string from the authorization server
     * @return the matching {@link OAuth2ErrorCode}, or {@link #NOT_STANDARDIZED_ERROR}
     */
    @JsonCreator
    @Contract(pure = true)
    public static @NotNull OAuth2ErrorCode fromString(@Nullable final String value) {

        if (value == null || value.isBlank()) {
            return NOT_STANDARDIZED_ERROR;
        }
        for (final OAuth2ErrorCode code : values()) {
            if (value.equals(code.standardizedNaming)) {
                return code;
            }
        }
        return NOT_STANDARDIZED_ERROR;
    }

    @Nullable
    private final String standardizedNaming;

}
