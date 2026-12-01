package net.nikomitk.ssoauth2.rfc;

import net.nikomitk.ssoauth2.tokens.Jwt;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * RFC 7515 – JSON Web Signature (JWS)
 * <p>
 * These checks cover compact serialization independently of signature verification.
 * <p>
 * Covered:
 * <ul>
 * <li>§2: base64url encoding without padding</li>
 * <li>§4.1.1: mandatory {@code alg} header parameter</li>
 * <li>§7.1: JWS compact serialization</li>
 * </ul>
 */
class RFC7515Test {

    /** RFC 7515 §7.1 */
    @Test
    void keepsSigningInputVerbatimAndDecodesSignatureOctets() {

        final String input = "eyJhbGciOiJIUzI1NiJ9.e30";
        final var jwt = Jwt.parse("test", input + ".-_8")
                           .orElseThrow();
        assertEquals(input, jwt.signingInput());
        assertArrayEquals(new byte[]{(byte) 0xfb, (byte) 0xff}, jwt.signature());
    }

    /** RFC 7515 §2 */
    @Test
    void base64UrlOmitsPadding() {

        assertTrue(Jwt.parse("test", "eyJhbGciOiJub25lIn0.e30=.")
                      .isEmpty());
    }

    /** RFC 7515 §7.1 */
    @Test
    void allThreeSegmentsMustBeBase64Url() {

        assertTrue(Jwt.parse("test", "eyJhbGciOiJIUzI1NiJ9.e30.*")
                      .isEmpty());
    }

    /** RFC 7515 §4.1.1 */
    @Test
    void headerWithoutAlgorithmIsRejected() {

        // header is "{}", which lacks the mandatory "alg" parameter
        assertTrue(Jwt.parse("test", "e30.e30.")
                      .isEmpty());
    }

}
