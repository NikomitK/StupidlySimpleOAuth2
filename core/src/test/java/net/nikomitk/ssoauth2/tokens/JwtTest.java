package net.nikomitk.ssoauth2.tokens;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import static net.nikomitk.ssoauth2.util.CoreUtil.REDACTED;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class JwtTest {

    private static final String TYPE = "test_token";
    private static final String HEADER = "{\"alg\":\"RS256\",\"kid\":\"key-1\",\"typ\":\"JWT\"}";
    private static final String SIGNATURE = "c2ln"; // base64url of "sig"

    private static String b64(final String json) {

        return Base64.getUrlEncoder()
                     .withoutPadding()
                     .encodeToString(json.getBytes(StandardCharsets.UTF_8));
    }

    private static String jwt(final String header, final String payload) {

        return b64(header) + "." + b64(payload) + "." + SIGNATURE;
    }

    private static Jwt parse(final String payload) {

        return Jwt.parse(TYPE, jwt(HEADER, payload))
                  .orElseThrow();
    }

    // ---------------------------------------------------------------- parsing

    @Test
    void parseDecodesHeaderClaimsTypeAndValue() {

        final String value = jwt(HEADER, "{\"iss\":\"https://issuer.example\",\"custom\":42}");

        final Jwt jwt = Jwt.parse(TYPE, value)
                           .orElseThrow();

        assertEquals(TYPE, jwt.type());
        assertEquals(value, jwt.value());
        assertEquals("RS256", jwt.headers()
                                 .get("alg"));
        assertEquals("https://issuer.example", jwt.claims()
                                                  .get("iss"));
        assertEquals(42, jwt.claims()
                            .get("custom"));
    }

    @Test
    void parseAcceptsPaddedBase64UrlSegments() {

        final String padded = Base64.getUrlEncoder()
                                    .encodeToString("{\"iss\":\"a\"}".getBytes(StandardCharsets.UTF_8));
        assertTrue(padded.endsWith("="), "test precondition: segment must actually be padded");

        final Optional<Jwt> jwt = Jwt.parse(TYPE, b64(HEADER) + "." + padded + "." + SIGNATURE);

        assertEquals(Optional.of("a"), jwt.orElseThrow()
                                          .issuer());
    }

    @Test
    void parseAcceptsUnsecuredJwtWithEmptySignature() {

        final String value = b64("{\"alg\":\"none\"}") + "." + b64("{\"iss\":\"a\"}") + ".";

        final Jwt jwt = Jwt.parse(TYPE, value)
                           .orElseThrow();

        assertEquals(Optional.of("none"), jwt.algorithm());
        assertEquals(0, jwt.signature().length);
    }

    @Test
    void parsePreservesNullClaimValues() {

        final Jwt jwt = parse("{\"nothing\":null}");

        assertTrue(jwt.claims()
                      .containsKey("nothing"));
        assertEquals(Optional.empty(), jwt.claim("nothing"));
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "opaque-access-token", "only.two", "a.b.c.d", "a.b.c.d.e", "...", "%%%.%%%.%%%", "a+b/c.a+b/c.sig"
    })
    void parseRejectsValuesThatAreNotThreePartBase64UrlJson(final String value) {

        assertEquals(Optional.empty(), Jwt.parse(TYPE, value));
    }

    @ParameterizedTest
    @ValueSource(strings = {"not json", "[1,2]", "\"string\"", "42", "null", "true", ""})
    void parseRejectsPayloadThatIsNotAJsonObject(final String payload) {

        assertEquals(Optional.empty(), Jwt.parse(TYPE, jwt(HEADER, payload)));
    }

    @ParameterizedTest
    @ValueSource(strings = {"not json", "[1,2]", "null", ""})
    void parseRejectsHeaderThatIsNotAJsonObject(final String header) {

        assertEquals(Optional.empty(), Jwt.parse(TYPE, jwt(header, "{}")));
    }

    @Test
    void parseAcceptsValueOfExactlyTheLimit() {

        final int limit = Jwt.MAX_LENGTH;
        String value = null;
        for (int size = 1; size < limit; size++) {
            final String candidate = jwt(HEADER, "{\"big\":\"" + "x".repeat(size) + "\"}");
            if (candidate.length() >= limit) {
                value = candidate;
                break;
            }
        }

        assertEquals(limit, value.length());
        assertTrue(Jwt.parse(TYPE, value)
                      .isPresent());
    }

    @Test
    void parseRejectsValuesLongerThanTheLimit() {

        final String payload = "{\"big\":\"" + "x".repeat(Jwt.MAX_LENGTH) + "\"}";

        assertEquals(Optional.empty(), Jwt.parse(TYPE, jwt(HEADER, payload)));
    }

    @Test
    void parseRejectsNullArguments() {

        assertThrows(NullPointerException.class, () -> Jwt.parse(null, "a.b.c"));
        assertThrows(NullPointerException.class, () -> Jwt.parse(TYPE, null));
    }

    // ---------------------------------------------------- signature material

    @Test
    void signingInputIsHeaderAndPayloadExactlyAsReceived() {

        final String header = b64(HEADER);
        final String payload = b64("{\"iss\":\"a\"}");

        final Jwt jwt = Jwt.parse(TYPE, header + "." + payload + "." + SIGNATURE)
                           .orElseThrow();

        assertEquals(header + "." + payload, jwt.signingInput());
    }

    @Test
    void signatureIsBase64UrlDecoded() {

        assertArrayEquals("sig".getBytes(StandardCharsets.UTF_8), parse("{}").signature());
    }

    // ---------------------------------------------------------- header params

    @Test
    void headerAccessorsReturnAlgorithmAndKeyId() {

        final Jwt jwt = parse("{}");

        assertEquals(Optional.of("RS256"), jwt.algorithm());
        assertEquals(Optional.of("key-1"), jwt.keyId());
    }

    @Test
    void headerAccessorsAreEmptyWhenAbsentOrNotStrings() {

        final Jwt jwt = Jwt.parse(TYPE, jwt("{\"alg\":5}", "{}"))
                           .orElseThrow();

        assertEquals(Optional.empty(), jwt.algorithm());
        assertEquals(Optional.empty(), jwt.keyId());
    }

    // ------------------------------------------------------ registered claims

    @Test
    void stringClaimAccessorsReturnValues() {

        final Jwt jwt = parse("{\"iss\":\"issuer\",\"sub\":\"subject\",\"jti\":\"id-1\"}");

        assertEquals(Optional.of("issuer"), jwt.issuer());
        assertEquals(Optional.of("subject"), jwt.subject());
        assertEquals(Optional.of("id-1"), jwt.id());
    }

    @Test
    void stringClaimAccessorsAreEmptyWhenAbsentOrNotStrings() {

        final Jwt absent = parse("{}");
        final Jwt wrongType = parse("{\"iss\":1,\"sub\":true,\"jti\":[\"x\"]}");

        for (final Jwt jwt : List.of(absent, wrongType)) {
            assertEquals(Optional.empty(), jwt.issuer());
            assertEquals(Optional.empty(), jwt.subject());
            assertEquals(Optional.empty(), jwt.id());
        }
    }

    @Test
    void audienceAcceptsSingleString() {

        assertEquals(List.of("client"), parse("{\"aud\":\"client\"}").audience());
    }

    @Test
    void audienceAcceptsArrayOfStrings() {

        assertEquals(List.of("a", "b"), parse("{\"aud\":[\"a\",\"b\"]}").audience());
    }

    @Test
    void audienceIgnoresNonStringArrayElements() {

        assertEquals(List.of("a"), parse("{\"aud\":[\"a\",1,null,{}]}").audience());
    }

    @ParameterizedTest
    @ValueSource(strings = {"{}", "{\"aud\":1}", "{\"aud\":null}", "{\"aud\":{}}"})
    void audienceIsEmptyWhenAbsentOrWrongType(final String payload) {

        assertEquals(List.of(), parse(payload).audience());
    }

    @Test
    void timeClaimsAreConvertedFromEpochSeconds() {

        final Jwt jwt = parse("{\"exp\":1700000300,\"iat\":1700000000,\"nbf\":1700000100}");

        assertEquals(Optional.of(Instant.ofEpochSecond(1700000300L)), jwt.expirationTime());
        assertEquals(Optional.of(Instant.ofEpochSecond(1700000000L)), jwt.issuedAt());
        assertEquals(Optional.of(Instant.ofEpochSecond(1700000100L)), jwt.notBefore());
    }

    @Test
    void timeClaimsHandleLargeAndFractionalNumbers() {

        final Jwt jwt = parse("{\"exp\":4102444800,\"iat\":1700000000.75}");

        assertEquals(Optional.of(Instant.ofEpochSecond(4102444800L)), jwt.expirationTime());
        assertEquals(Optional.of(Instant.ofEpochSecond(1700000000L)), jwt.issuedAt());
    }

    @ParameterizedTest
    @ValueSource(strings = {"{}", "{\"exp\":\"1700000000\"}", "{\"exp\":null}", "{\"exp\":true}", "{\"exp\":1e30}", "{\"exp\":-1e30}"})
    void timeClaimsAreEmptyWhenAbsentNotNumericOrOutOfRange(final String payload) {

        final Jwt jwt = parse(payload);

        assertEquals(Optional.empty(), jwt.expirationTime());
    }

    @Test
    void claimReturnsRawClaimValue() {

        final Jwt jwt = parse("{\"email\":\"a@example.com\"}");

        assertEquals(Optional.of("a@example.com"), jwt.claim("email"));
        assertEquals(Optional.empty(), jwt.claim("missing"));
    }

    // ---------------------------------------------------------- immutability

    @Test
    void headersAndClaimsAreUnmodifiable() {

        final Jwt jwt = parse("{\"iss\":\"a\"}");

        assertThrows(UnsupportedOperationException.class, () -> jwt.claims()
                                                                   .put("x", "y"));
        assertThrows(UnsupportedOperationException.class, () -> jwt.headers()
                                                                   .put("x", "y"));
    }

    // ------------------------------------------------------------ subclassing

    private static final class SubJwt extends Jwt {

        SubJwt(final Jwt other) {

            super(other);
        }

    }

    @Test
    void copyConstructorKeepsTypeValueHeadersAndClaims() {

        final Jwt original = parse("{\"iss\":\"a\"}");

        final Jwt copy = new SubJwt(original);

        assertEquals(original.type(), copy.type());
        assertEquals(original.value(), copy.value());
        assertEquals(original.headers(), copy.headers());
        assertEquals(original.claims(), copy.claims());
        assertEquals(Optional.of("a"), copy.issuer());
    }

    @Test
    void constructorCopiesTheGivenMaps() {

        final Map<String, Object> claims = new java.util.HashMap<>(Map.of("iss", "a"));

        final Jwt jwt = new Jwt(TYPE, "h.p.s", Map.of(), claims);
        claims.put("iss", "changed");

        assertEquals(Optional.of("a"), jwt.issuer());
    }

    // ------------------------------------------------------- equals/toString

    @Test
    void jwtsWithSameTypeAndValueAreEqual() {

        final String value = jwt(HEADER, "{\"iss\":\"a\"}");

        assertEquals(Jwt.parse(TYPE, value)
                        .orElseThrow(), Jwt.parse(TYPE, value)
                                           .orElseThrow());
    }

    @Test
    void toStringRedactsTheTokenValueButShowsAlgorithm() {

        final String value = jwt(HEADER, "{\"iss\":\"a\"}");

        final String text = Jwt.parse(TYPE, value)
                               .orElseThrow()
                               .toString();

        assertFalse(text.contains(value));
        assertFalse(text.contains(b64("{\"iss\":\"a\"}")));
        assertTrue(text.contains(REDACTED));
        assertTrue(text.contains("RS256"));
        assertTrue(text.contains(TYPE));
    }

}
