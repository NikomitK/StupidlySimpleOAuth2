package net.nikomitk.ssoauth2.pubclient.rfc;

import com.sun.net.httpserver.HttpServer;
import net.nikomitk.ssoauth2.pubclient.authcodeflow.states.AwaitingAuthCode;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.net.ConnectException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.URI;
import java.util.concurrent.ScheduledThreadPoolExecutor;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * RFC 8252 – OAuth 2.0 for Native Apps
 * <p>
 * Covered:
 * <ul>
 * <li>§7.3: loopback interface redirection</li>
 * <li>§8.3: loopback redirect considerations</li>
 * </ul>
 * <p>
 * Not covered:
 * <ul>
 * <li>§7.3: attempting to bind to both the IPv4 and the IPv6 loopback interface (RECOMMENDED). The loopback address comes from {@code InetAddress.getLoopbackAddress()} and cannot be forced to IPv6 in a test.</li>
 * <li>§7.3: an IPv6 loopback redirect URI ({@code http://[::1]:{port}/{path}}). Only whichever literal the host provides is exercised.</li>
 * </ul>
 */
class RFC8252Test extends AuthorizationFlowFixture {

    /** RFC 8252 §7.3 */
    @Test
    void advertisesAReachableLoopbackIpLiteralAndAvailablePort() throws Exception {

        final var authorization = start();
        final URI redirect = URI.create(authorization.get("redirect_uri"));
        assertEquals("http", redirect.getScheme());
        assertTrue(redirect.getHost()
                           .matches("[0-9.]+|\\[[0-9A-Fa-f:]+\\]"));
        assertTrue(InetAddress.getByName(redirect.getHost())
                              .isLoopbackAddress());
        assertTrue(redirect.getPort() > 0);
        assertEquals(200, callback(redirect.toString(), "code=sample&state=" + authorization.get("state")));
    }

    /** RFC 8252 §8.3 */
    @Test
    void listenerIsClosedAfterReceivingTheAuthorizationResponse() throws Exception {

        final var authorization = start();
        final URI redirect = URI.create(authorization.get("redirect_uri"));
        exchangeCode(authorization, TOKEN_RESPONSE);
        try (final Socket probe = new Socket()) {
            assertThrows(ConnectException.class, () -> probe.connect(new InetSocketAddress(redirect.getHost(), redirect.getPort()), 1000));
        }
    }

    /** RFC 8252 §8.3 */
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void closingListenerCancelsItsTimeoutRegardlessOfRegistrationOrder(final boolean closeFirst) throws Exception {

        // The scheduled timeout belongs to the loopback listener's lifetime (§8.3).
        final var listener = HttpServer.create();
        final var waiting = new AwaitingAuthCode(listener, "redirect", "state", "verifier", "authorization");
        final var scheduler = new ScheduledThreadPoolExecutor(1);
        try {
            final var timeout = scheduler.schedule(() -> {
            }, 1, TimeUnit.DAYS);
            if (closeFirst) {
                waiting.close();
                waiting.setTimeout(timeout);
            } else {
                waiting.setTimeout(timeout);
                assertFalse(timeout.isCancelled());
                waiting.close();
            }
            assertTrue(timeout.isCancelled());
        } finally {
            scheduler.shutdownNow();
            listener.stop(0);
        }
    }

}
