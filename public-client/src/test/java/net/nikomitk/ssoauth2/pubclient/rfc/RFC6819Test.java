package net.nikomitk.ssoauth2.pubclient.rfc;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;

/**
 * RFC 6819 – OAuth 2.0 Threat Model and Security Considerations
 * <p>
 * Covered:
 * <ul>
 * <li>§5.3.5: linking the {@code state} parameter to the user agent session</li>
 * </ul>
 */
class RFC6819Test extends AuthorizationFlowFixture {

    /** RFC 6819 §5.3.5 */
    @Test
    void startingANewTransactionGeneratesFreshState() {

        final String first = start().get("state");
        assertFalse(first.isBlank());
        flow.reset();
        final String second = startConfiguredFlow().get("state");
        assertFalse(second.isBlank());
        assertNotEquals(first, second);
    }

}
