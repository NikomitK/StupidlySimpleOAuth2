package net.nikomitk.ssoauth2.rfc;

import net.nikomitk.ssoauth2.security.PKCE;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * RFC 7636 – Proof Key for Code Exchange by OAuth Public Clients
 * <p>
 * Covered:
 * <ul>
 * <li>§4.1: code verifier</li>
 * <li>§4.2: code challenge</li>
 * <li>Appendix B: S256 example</li>
 * </ul>
 */
class RFC7636Test {

    /** RFC 7636 §4.1 */
    @ParameterizedTest
    @ValueSource(ints = {32, 64, 96})
    void generatedVerifierSatisfiesTheWireGrammar(final int byteCount) {

        assertTrue(PKCE.generateCodeVerifier(byteCount)
                       .matches("[A-Za-z0-9._~-]{43,128}"));
    }

    /** RFC 7636 §4.2 and Appendix B */
    @Test
    void s256MatchesPublishedChallenge() {

        assertEquals("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM", PKCE.S256.generateCodeChallenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"));
    }

    /** RFC 7636 §4.1 */
    @Test
    void separateRequestsReceiveFreshVerifiersOfTheSameLength() {

        assertNotEquals(PKCE.generateCodeVerifier(32), PKCE.generateCodeVerifier(32));
    }

}
