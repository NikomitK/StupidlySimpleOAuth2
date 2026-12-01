package net.nikomitk.ssoauth2.rfc;

import net.nikomitk.ssoauth2.tokens.Jwt;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * RFC 7516 – JSON Web Encryption (JWE)
 * <p>
 * Covered:
 * <ul>
 * <li>Appendix A.3.7: a compact JWE, which is outside the JWS decoder's supported input</li>
 * </ul>
 */
class RFC7516Test {

    /** RFC 7516 Appendix A.3.7 */
    @Test
    void compactJweIsNotReturnedAsDecodedClaims() {

        final String encrypted = "eyJhbGciOiJBMTI4S1ciLCJlbmMiOiJBMTI4Q0JDLUhTMjU2In0." + "6KB707dM9YTIgHtLvtgWQ8mKwboJW3of9locizkDTHzBC2IlrT1oOQ." + "AxY8DCtDaGlsbGljb3RoZQ.KDlTtXchhZTGufMYmOYGS4HffxPSUrfmqCHXaI9wOGY.U0m_YmjN04DJvceFICbCVQ";
        assertTrue(Jwt.parse("test", encrypted)
                      .isEmpty());
    }

}
