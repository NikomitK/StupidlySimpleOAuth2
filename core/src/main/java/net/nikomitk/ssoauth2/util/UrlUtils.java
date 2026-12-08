package net.nikomitk.ssoauth2.util;


import com.sun.net.httpserver.HttpExchange;
import lombok.AccessLevel;
import lombok.NoArgsConstructor;
import lombok.NonNull;
import org.jetbrains.annotations.Contract;
import org.jetbrains.annotations.NotNull;
import org.jetbrains.annotations.Nullable;

import java.net.*;
import java.nio.charset.StandardCharsets;
import java.util.StringJoiner;

import static net.nikomitk.ssoauth2.util.CoreUtil.urlEncode;

/**
 * Utility class for parsing query parameters, validating URLs, and building URLs with query strings.
 */
@NoArgsConstructor(access = AccessLevel.PRIVATE)
final public class UrlUtils {

    /**
     * Gets the value of a query parameter from the request URI of the given HttpExchange.
     *
     * @param exchange the HttpExchange object containing the request URI.
     * @param parameterName the name of the query parameter to retrieve.
     * @return the value of the query parameter, or null if the parameter is not present in the request URI.
     */
    @Contract(pure = true)
    public static @Nullable String getQueryParameter(@NonNull final HttpExchange exchange, @NonNull final String parameterName) {

        final String query = exchange.getRequestURI()
                                     .getRawQuery();
        if (query == null) {
            return null;
        }
        return getQueryParameter(query, parameterName);
    }

    /**
     * Gets the value of a query parameter from the given raw query string.
     *
     * @param rawQuery the raw query string.
     * @param parameterName the name of the query parameter to retrieve.
     * @return the value of the query parameter, or null if the parameter is not present in the raw query string.
     */
    @Contract(pure = true)
    public static @Nullable String getQueryParameter(@NonNull final String rawQuery, @NonNull final String parameterName) {

        if (rawQuery.isBlank()) {
            return null;
        }

        for (final String pair : rawQuery.split("&")) {
            final String[] parts = pair.split("=", 2);
            if (URLDecoder.decode(parts[0], StandardCharsets.UTF_8)
                          .equals(parameterName)) {
                return parts.length == 2 ? URLDecoder.decode(parts[1], StandardCharsets.UTF_8) : "";
            }
        }
        return null;
    }

    /**
     * Checks if the given string is a valid URL.
     *
     * @param url the string to check.
     * @return true if the string is a valid URL, false otherwise.
     */
    @Contract(value = "null -> false", pure = true)
    public static boolean isValidUrl(@Nullable final String url) {

        if (url == null || url.isBlank()) {
            return false;
        }
        try {
            new URI(url).toURL();
            return true;
        } catch (final URISyntaxException | MalformedURLException | IllegalArgumentException e) {
            return false;
        }
    }

    /**
     * A builder class for constructing URLs with query parameters.
     * <p>
     * The given URL is split into its components (scheme, authority, path, query and fragment), similar to {@link URI}.
     * The components are kept in their raw, already encoded form, so they are never decoded or encoded twice.
     * Added query parameters are appended to the query the URL already has, and {@link #build()} puts all components
     * back together. As required for authorization and token endpoints by
     * <a href="https://www.rfc-editor.org/info/rfc6749/#section-3.1">RFC6749 Section 3.1</a>, an existing query is retained.
     *
     * @see <a href="https://www.rfc-editor.org/info/rfc6749/#section-3.1">RFC6749 Section 3.1</a>
     */
    public static final class Builder {

        private final StringJoiner query = new StringJoiner("&");
        private final String scheme;
        private final @Nullable String rawAuthority;
        private final String rawPath;
        private final @Nullable String rawFragment;

        /**
         * Creates a new Builder instance with the specified base URL.
         *
         * @param basepath the URL to build upon. Must be a valid, non-opaque URL. It may already contain a query and a fragment,
         *                 which are retained: added parameters are appended to the existing query and the fragment stays at the end.
         * @throws IllegalArgumentException if the URL is not valid
         */
        public Builder(@NonNull final String basepath) {

            if (!isValidUrl(basepath)) {
                throw new IllegalArgumentException("Invalid base path: " + basepath);
            }
            final URI uri = URI.create(basepath);
            if (uri.isOpaque()) {
                throw new IllegalArgumentException("Invalid base path: " + basepath);
            }
            this.scheme = uri.getScheme();
            this.rawAuthority = uri.getRawAuthority();
            this.rawPath = uri.getRawPath() == null ? "" : uri.getRawPath();
            this.rawFragment = uri.getRawFragment();
            final String existingQuery = uri.getRawQuery();
            if (existingQuery != null && !existingQuery.isEmpty()) {
                query.add(existingQuery);
            }
        }

        /**
         * Convenience method to create a new Builder instance with the specified base URL.
         *
         * @param basepath the URL to build upon. Must be a valid, non-opaque URL. It may already contain a query and a fragment, which are retained.
         * @return a new Builder instance with the specified base URL.
         * @throws IllegalArgumentException if the URL is not valid
         */
        @Contract("_ -> new")
        public static @NotNull Builder withBasePath(@NonNull final String basepath) {

            return new Builder(basepath);
        }

        /**
         * Adds a query parameter to the URL being built.
         *
         * @param key the key of the query parameter to add. Must not be blank.
         * @param value the value of the query parameter to add. Must not be null, but can be blank.
         * @return this Builder instance, allowing for method chaining.
         */
        @Contract("_, _ -> this")
        public @NotNull Builder addQueryParameter(@NonNull final String key, @NonNull final String value) {

            if (key.isBlank()) {
                throw new IllegalArgumentException("Query parameter key must not be blank");
            }

            query.add(urlEncode(key) + "=" + urlEncode(value));
            return this;
        }

        /**
         * Adds a query parameter to the URL being built, if the value is not null.
         *
         * @param key the key of the query parameter to add. Must not be blank.
         * @param value the value of the query parameter to add. May be null.
         * @return this Builder instance, allowing for method chaining.
         */
        @Contract("_, _ -> this")
        public @NotNull Builder addNullableQueryParameter(@NonNull final String key, @Nullable final String value) {

            if (value != null) {
                return addQueryParameter(key, value);
            }
            return this;
        }

        /**
         * Builds the final URL string by putting the components back together: the scheme, the authority and the path of the
         * base URL, followed by its existing query and the added query parameters, and finally the fragment, if any.
         * An existing query is retained as required by
         * <a href="https://www.rfc-editor.org/info/rfc6749/#section-3.1">RFC6749 Section 3.1</a>.
         *
         * @return the final URL string.
         * @see <a href="https://www.rfc-editor.org/info/rfc6749/#section-3.1">RFC6749 Section 3.1</a>
         */
        @Contract(pure = true)
        public @NotNull String build() {

            final StringBuilder url = new StringBuilder(scheme).append(':');
            if (rawAuthority != null) {
                url.append("//")
                   .append(rawAuthority);
            }
            url.append(rawPath);
            if (query.length() > 0) {
                url.append('?')
                   .append(query);
            }
            if (rawFragment != null) {
                url.append('#')
                   .append(rawFragment);
            }
            return url.toString();
        }

    }

}
