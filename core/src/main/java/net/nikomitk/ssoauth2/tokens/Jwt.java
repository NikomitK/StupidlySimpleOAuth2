package net.nikomitk.ssoauth2.tokens;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.ObjectReader;
import lombok.EqualsAndHashCode;
import lombok.NonNull;
import net.nikomitk.ssoauth2.util.CoreUtil;
import org.jetbrains.annotations.Contract;
import org.jetbrains.annotations.NotNull;

import java.io.IOException;
import java.math.BigDecimal;
import java.math.RoundingMode;
import java.nio.ByteBuffer;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.time.DateTimeException;
import java.time.Instant;
import java.util.Base64;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import static net.nikomitk.ssoauth2.util.CoreUtil.REDACTED;

/**
 * A decoded, <b>unverified</b> JSON Web Token in JWS compact serialization.
 * Neither the signature nor any claim is checked, so nothing read from this class may be used for trust decisions.
 *
 * @see <a href="https://www.rfc-editor.org/info/rfc7519/#section-3">RFC7519 Section 3</a>
 * @see <a href="https://www.rfc-editor.org/info/rfc7519/#section-4.1">RFC7519 Section 4.1</a>
 */
@EqualsAndHashCode(callSuper = true)
public class Jwt extends RawToken {

    private static final ObjectMapper MAPPER = CoreUtil.createObjectMapper();
    private static final TypeReference<Map<String, Object>> JSON_OBJECT = new TypeReference<>() {};
    private static final ObjectReader OBJECT_READER = MAPPER.readerFor(JSON_OBJECT)
                                                            .with(DeserializationFeature.FAIL_ON_TRAILING_TOKENS);
    /**
     * The maximum length of a compact serialization accepted by {@link #parse(String, String)}, in characters (64 KiB).
     * <p>
     * This limit is an <b>arbitrary library choice</b>. Neither
     * <a href="https://www.rfc-editor.org/info/rfc7515/">RFC7515</a> nor
     * <a href="https://www.rfc-editor.org/info/rfc7519/">RFC7519</a> defines a maximum size. It exists so that arbitrary token values,
     * which are never trusted, cannot make the library base64-decode and JSON-parse unbounded input. The value was chosen with these
     * sizes in mind:
     * <ul>
     * <li>Access tokens are sent in the {@code Authorization} header of every resource request, and many servers and proxies limit a
     * whole request header block to about 8 KiB (e.g. nginx and Tomcat by default). A JWT used as access token therefore rarely
     * exceeds a few KiB.</li>
     * <li>ID tokens are not sent in headers and can be larger, for example with many group or role claims. Some providers replace
     * oversized claims with a reference instead of embedding them.</li>
     * <li>64 KiB leaves a generous margin over both cases, while the cost of decoding input of this size is still negligible.</li>
     * </ul>
     * Longer values are treated like any other value that is not a readable JWT: {@link #parse(String, String)} returns an empty result.
     */
    public static final int MAX_LENGTH = 64 * 1024;

    private final Map<String, Object> claims;
    private final Map<String, Object> headers;

    /**
     * Creates a JWT from already decoded parts. Intended for {@link #parse(String, String)} and subclasses.
     *
     * @param type    the token type name
     * @param value   the complete compact serialization
     * @param headers the decoded JOSE header
     * @param claims  the decoded claims set
     */
    protected Jwt(@NonNull final String type, @NonNull final String value, @NonNull final Map<String, Object> headers, @NonNull final Map<String, Object> claims) {

        super(type, value);
        this.headers = Collections.unmodifiableMap(new LinkedHashMap<>(headers));
        this.claims = Collections.unmodifiableMap(new LinkedHashMap<>(claims));
    }

    /**
     * Copy constructor for subclasses that wrap an already parsed JWT.
     *
     * @param other the parsed JWT to copy
     */
    protected Jwt(@NonNull final Jwt other) {

        super(other.type(), other.value());
        this.headers = other.headers;
        this.claims = other.claims;
    }

    /**
     * Decodes a JWT in JWS compact serialization as described in
     * <a href="https://www.rfc-editor.org/info/rfc7515/#section-7.1">RFC7515 Section 7.1</a>, using the base64url encoding from
     * <a href="https://www.rfc-editor.org/info/rfc7515/#section-2">RFC7515 Section 2</a>.
     * This only performs the splitting, decoding and JSON structure checks (steps 1 to 5) of
     * <a href="https://www.rfc-editor.org/info/rfc7519/#section-7.2">RFC7519 Section 7.2</a>.
     * The signature and the claims are <b>not</b> validated.
     * Values longer than {@link #MAX_LENGTH} characters are rejected without being decoded.
     * All three segments, including the signature, must be valid base64url without padding (see {@link CoreUtil#isValidBase64Url(String)}).
     * Values with five parts are encrypted JWTs
     * (<a href="https://www.rfc-editor.org/info/rfc7516/#section-7.1">RFC7516 Section 7.1</a>) and cannot be read, so they are rejected.
     *
     * @param type  the token type name to assign
     * @param value the compact serialization
     * @return the decoded JWT, or empty if the value is not a readable JWS (e.g. opaque, encrypted or malformed)
     * @see <a href="https://www.rfc-editor.org/info/rfc7515/#section-7.1">RFC7515 Section 7.1</a>
     * @see <a href="https://www.rfc-editor.org/info/rfc7519/#section-7.2">RFC7519 Section 7.2</a>
     */
    public static @NotNull Optional<Jwt> parse(@NonNull final String type, @NonNull final String value) {

        if (value.length() > MAX_LENGTH) {
            return Optional.empty();
        }

        final String[] parts = value.split("\\.", -1);
        if (parts.length != 3) {
            return Optional.empty();
        }
        // all three segments must be base64url without padding, including the signature, which is not decoded here
        for (final String part : parts) {
            if (!CoreUtil.isValidBase64Url(part)) {
                return Optional.empty();
            }
        }

        try {
            final Map<String, Object> header = decodeObject(parts[0]);
            if (!(header.get("alg") instanceof final String alg) || alg.isEmpty()) { // "alg" is mandatory (RFC 7515 4.1.1)
                return Optional.empty();
            }
            if (header.containsKey("crit")) { // no critical header extensions are understood in this library (RFC 7515 4.1.11)
                return Optional.empty();
            }
            return Optional.of(new Jwt(type, value, header, decodeObject(parts[1])));
        } catch (final IllegalArgumentException | IOException e) {
            return Optional.empty();
        }
    }

    /**
     * Decodes a base64url encoded header or payload segment into a JSON object, as required by steps 3 and 4 of
     * <a href="https://www.rfc-editor.org/info/rfc7519/#section-7.2">RFC7519 Section 7.2</a>.
     * <ul>
     * <li>The octets must be a strict UTF-8 encoding. Malformed or unmappable input is rejected instead of being replaced, and Jackson
     * is not allowed to auto-detect UTF-16 or UTF-32.</li>
     * <li>The text must be exactly one complete JSON object. Trailing content after the object, as well as the JSON literal
     * {@code null}, is rejected.</li>
     * </ul>
     * The segment is expected to be validated as base64url without padding by the caller, see {@link CoreUtil#isValidBase64Url(String)}.
     *
     * @param segment the base64url encoded segment (header or payload)
     * @return the decoded JSON object
     * @throws IOException              if the octets are not valid UTF-8 or the text is not exactly one JSON object
     * @throws IllegalArgumentException if the segment is not valid base64url
     * @see <a href="https://www.rfc-editor.org/info/rfc7519/#section-7.2">RFC7519 Section 7.2</a>
     * @see <a href="https://www.rfc-editor.org/info/rfc7515/#section-2">RFC7515 Section 2</a>
     */
    private static Map<String, Object> decodeObject(final String segment) throws IOException {

        final byte[] decodedBytes = Base64.getUrlDecoder()
                                          .decode(segment);
        final String json = StandardCharsets.UTF_8.newDecoder()
                                                  .onMalformedInput(CodingErrorAction.REPORT)
                                                  .onUnmappableCharacter(CodingErrorAction.REPORT)
                                                  .decode(ByteBuffer.wrap(decodedBytes))
                                                  .toString();
        final Map<String, Object> decoded = OBJECT_READER.readValue(json);
        if (decoded == null) { // the JSON literal "null" deserializes to null instead of failing
            throw new IOException("Segment is not a JSON object");
        }
        return decoded;
    }

    /**
     * Returns the signing input exactly as received (<code>header.payload</code>), as needed for signature verification.
     *
     * @return the signing input
     */
    @Contract(pure = true)
    public @NotNull String signingInput() {

        return value().substring(0, value().lastIndexOf('.'));
    }

    /**
     * Returns the decoded signature bytes.
     *
     * @return the signature, empty for unsecured JWTs
     */
    @Contract(pure = true)
    public byte @NotNull [] signature() {

        return Base64.getUrlDecoder()
                     .decode(value().substring(value().lastIndexOf('.') + 1));
    }

    /**
     * Returns the decoded JOSE header.
     *
     * @return an unmodifiable map of header parameters
     */
    @Contract(pure = true)
    public @NotNull Map<String, Object> headers() {

        return headers;
    }

    /**
     * Returns the decoded claims set.
     *
     * @return an unmodifiable map of claims
     */
    @Contract(pure = true)
    public @NotNull Map<String, Object> claims() {

        return claims;
    }

    /**
     * Returns a single claim.
     *
     * @param name the claim name
     * @return the claim value, or empty if absent or null
     */
    public @NotNull Optional<Object> claim(@NonNull final String name) {

        return Optional.ofNullable(claims.get(name));
    }

    /**
     * Returns the signing algorithm ({@code alg} header) as described in
     * <a href="https://www.rfc-editor.org/info/rfc7515/#section-4.1.1">RFC7515 Section 4.1.1</a>.
     *
     * @return the algorithm, or empty if absent
     * @see <a href="https://www.rfc-editor.org/info/rfc7515/#section-4.1.1">RFC7515 Section 4.1.1</a>
     */
    public @NotNull Optional<String> algorithm() {

        return stringOf(headers.get("alg"));
    }

    /**
     * Returns the key id ({@code kid} header) as described in
     * <a href="https://www.rfc-editor.org/info/rfc7515/#section-4.1.4">RFC7515 Section 4.1.4</a>.
     *
     * @return the key id, or empty if absent
     * @see <a href="https://www.rfc-editor.org/info/rfc7515/#section-4.1.4">RFC7515 Section 4.1.4</a>
     */
    public @NotNull Optional<String> keyId() {

        return stringOf(headers.get("kid"));
    }

    /**
     * Returns the issuer ({@code iss} claim) as described in
     * <a href="https://www.rfc-editor.org/info/rfc7519/#section-4.1.1">RFC7519 Section 4.1.1</a>.
     *
     * @return the issuer, or empty if absent
     * @see <a href="https://www.rfc-editor.org/info/rfc7519/#section-4.1.1">RFC7519 Section 4.1.1</a>
     */
    public @NotNull Optional<String> issuer() {

        return stringOf(claims.get("iss"));
    }

    /**
     * Returns the subject ({@code sub} claim) as described in
     * <a href="https://www.rfc-editor.org/info/rfc7519/#section-4.1.2">RFC7519 Section 4.1.2</a>.
     *
     * @return the subject, or empty if absent
     * @see <a href="https://www.rfc-editor.org/info/rfc7519/#section-4.1.2">RFC7519 Section 4.1.2</a>
     */
    public @NotNull Optional<String> subject() {

        return stringOf(claims.get("sub"));
    }

    /**
     * Returns the JWT id ({@code jti} claim) as described in
     * <a href="https://www.rfc-editor.org/info/rfc7519/#section-4.1.7">RFC7519 Section 4.1.7</a>.
     *
     * @return the id, or empty if absent
     * @see <a href="https://www.rfc-editor.org/info/rfc7519/#section-4.1.7">RFC7519 Section 4.1.7</a>
     */
    public @NotNull Optional<String> id() {

        return stringOf(claims.get("jti"));
    }

    /**
     * Returns the audience ({@code aud} claim), which may be a single string or an array of strings in the token, as described in
     * <a href="https://www.rfc-editor.org/info/rfc7519/#section-4.1.3">RFC7519 Section 4.1.3</a>.
     *
     * @return the audiences, empty if absent
     * @see <a href="https://www.rfc-editor.org/info/rfc7519/#section-4.1.3">RFC7519 Section 4.1.3</a>
     */
    public @NotNull List<String> audience() {

        final Object aud = claims.get("aud");
        if (aud instanceof final String single) {
            return List.of(single);
        }
        if (aud instanceof final List<?> list) {
            return list.stream()
                       .filter(String.class::isInstance)
                       .map(String.class::cast)
                       .toList();
        }
        return List.of();
    }

    /**
     * Returns the expiration time ({@code exp} claim) as described in
     * <a href="https://www.rfc-editor.org/info/rfc7519/#section-4.1.4">RFC7519 Section 4.1.4</a>.
     *
     * @return the expiration time, or empty if absent or not a valid numeric date
     * @see <a href="https://www.rfc-editor.org/info/rfc7519/#section-4.1.4">RFC7519 Section 4.1.4</a>
     */
    public @NotNull Optional<Instant> expirationTime() {

        return instantOf(claims.get("exp"));
    }

    /**
     * Returns the issued-at time ({@code iat} claim) as described in
     * <a href="https://www.rfc-editor.org/info/rfc7519/#section-4.1.6">RFC7519 Section 4.1.6</a>.
     *
     * @return the issue time, or empty if absent or not a valid numeric date
     * @see <a href="https://www.rfc-editor.org/info/rfc7519/#section-4.1.6">RFC7519 Section 4.1.6</a>
     */
    public @NotNull Optional<Instant> issuedAt() {

        return instantOf(claims.get("iat"));
    }

    /**
     * Returns the not-before time ({@code nbf} claim) as described in
     * <a href="https://www.rfc-editor.org/info/rfc7519/#section-4.1.5">RFC7519 Section 4.1.5</a>.
     *
     * @return the not-before time, or empty if absent or not a valid numeric date
     * @see <a href="https://www.rfc-editor.org/info/rfc7519/#section-4.1.5">RFC7519 Section 4.1.5</a>
     */
    public @NotNull Optional<Instant> notBefore() {

        return instantOf(claims.get("nbf"));
    }

    private static Optional<String> stringOf(final Object value) {

        return value instanceof final String s ? Optional.of(s) : Optional.empty();
    }

    private static Optional<Instant> instantOf(final Object value) {

        final BigDecimal seconds;
        if (value instanceof final BigDecimal decimal) {
            seconds = decimal;
        } else if (value instanceof final Number number) {
            seconds = new BigDecimal(number.toString());
        } else {
            return Optional.empty();
        }

        try {
            if (seconds.precision() - seconds.scale() > 19) {
                // more than 19 significant digits, which is too large to fit in a long
                return Optional.empty();
            }
            final BigDecimal whole = seconds.setScale(0, RoundingMode.FLOOR);
            final long nanos = seconds.subtract(whole)
                                      .movePointRight(9)
                                      .setScale(0, RoundingMode.FLOOR)
                                      .longValueExact();
            return Optional.of(Instant.ofEpochSecond(whole.longValueExact(), nanos));
        } catch (final ArithmeticException | DateTimeException e) {
            return Optional.empty();
        }
    }

    @Override
    public String toString() {

        return "Jwt [type=" + type() + ", alg=" + algorithm().orElse("?") + ", value=" + REDACTED + "]";
    }

}
