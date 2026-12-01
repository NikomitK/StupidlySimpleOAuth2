package net.nikomitk.ssoauth2.rfc;

import net.nikomitk.ssoauth2.tokens.Jwt;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Base64;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * RFC 7519 – JSON Web Token (JWT)
 * <p>
 * Covered:
 * <ul>
 * <li>§2: NumericDate</li>
 * <li>§4.1.3: {@code aud} claim</li>
 * <li>§6: unsecured JWTs</li>
 * <li>§7.2: validating a JWT</li>
 * </ul>
 */
class RFC7519Test {

    private static String segment(final String json) {

        return Base64.getUrlEncoder()
                     .withoutPadding()
                     .encodeToString(json.getBytes(StandardCharsets.UTF_8));
    }

    private static Jwt unsecured(final String claims) {

        return Jwt.parse("test", segment("{\"alg\":\"none\"}") + "." + segment(claims) + ".")
                  .orElseThrow();
    }

    /** RFC 7519 §4.1.3 */
    @Test
    void bothAudienceRepresentationsRetainTheirValues() {

        assertEquals(List.of("a"), unsecured("{\"aud\":\"a\"}").audience());
        assertEquals(List.of("a", "A"), unsecured("{\"aud\":[\"a\",\"A\"]}").audience());
    }

    /** RFC 7519 §2 */
    @Test
    void fractionalNumericDatesRetainSubsecondPrecision() {

        final var jwt = unsecured("{\"iat\":0.25,\"nbf\":-0.25,\"exp\":1.5}");
        assertEquals(Instant.ofEpochMilli(250), jwt.issuedAt()
                                                   .orElseThrow());
        assertEquals(Instant.ofEpochMilli(-250), jwt.notBefore()
                                                    .orElseThrow());
        assertEquals(Instant.ofEpochMilli(1500), jwt.expirationTime()
                                                    .orElseThrow());
    }

    /** RFC 7519 §7.2 step 4 */
    @Test
    void headerMustBeOneCompleteJsonObject() {

        assertTrue(Jwt.parse("test", segment("{\"alg\":\"none\"} {}") + ".e30.")
                      .isEmpty());
    }

    /** RFC 7519 §7.2 steps 3 and 4 */
    @Test
    void headerMustBeUtf8() {

        final byte[] utf16 = "{\"alg\":\"none\"}".getBytes(StandardCharsets.UTF_16);
        final String header = Base64.getUrlEncoder()
                                    .withoutPadding()
                                    .encodeToString(utf16);
        assertTrue(Jwt.parse("test", header + ".e30.")
                      .isEmpty());
    }

    /** RFC 7519 §7.2 step 5, RFC 7515 §4.1.11 */
    @Test
    void unsupportedCriticalHeaderCannotSatisfySectionSevenPointTwoStepFive() {

        final String header = segment("{\"alg\":\"none\",\"crit\":[\"example\"],\"example\":true}");
        assertTrue(Jwt.parse("test", header + ".e30.")
                      .isEmpty());
    }

}
