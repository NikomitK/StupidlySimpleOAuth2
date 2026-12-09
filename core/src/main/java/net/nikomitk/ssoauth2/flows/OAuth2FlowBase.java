package net.nikomitk.ssoauth2.flows;

import com.fasterxml.jackson.databind.ObjectMapper;
import lombok.NonNull;
import net.nikomitk.ssoauth2.configuration.OAuth2FlowConfiguration;
import net.nikomitk.ssoauth2.exception.OAuth2FlowInvalidTransitionException;
import net.nikomitk.ssoauth2.exception.OAuth2FlowWrongStateException;
import net.nikomitk.ssoauth2.flows.types.OAuth2Flow;
import net.nikomitk.ssoauth2.states.AuthorizedState;
import net.nikomitk.ssoauth2.states.ClosableState;
import net.nikomitk.ssoauth2.states.ExpiringState;
import net.nikomitk.ssoauth2.states.OAuth2FlowState;
import net.nikomitk.ssoauth2.states.RefreshableState;
import net.nikomitk.ssoauth2.states.StatelessFlowState;
import net.nikomitk.ssoauth2.tokens.OAuth2AccessToken;
import net.nikomitk.ssoauth2.tokens.Token;
import net.nikomitk.ssoauth2.util.CoreUtil;
import net.nikomitk.ssoauth2.util.FlowUtil;
import net.nikomitk.ssoauth2.util.HttpFormBodyBuilder;
import org.jetbrains.annotations.Contract;
import org.jetbrains.annotations.NotNull;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.net.http.HttpResponse.BodyHandlers;
import java.time.Duration;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;

/**
 * Abstract base class for all OAuth2 flows.
 */
@SuppressWarnings("unused")
public abstract class OAuth2FlowBase implements OAuth2Flow {

    /**
     * Shared {@link ObjectMapper} instance configured to ignore unknown JSON properties.
     */
    protected static final ObjectMapper objectMapper = CoreUtil.createObjectMapper();
    protected final FlowUtil flowUtil;
    private volatile OAuth2FlowState state;
    private final Object lock;
    private final OAuth2FlowConfiguration configuration;
    private static final ScheduledExecutorService scheduler = CoreUtil.createScheduler();

    /**
     * Initializes the common lock object, sets the initial state, and configures the flow.
     *
     * @param lock          the object to lock on for synchronizing state transitions
     * @param initialState  the initial state of the flow
     * @param configuration the configuration for the OAuth2 flow
     */
    protected OAuth2FlowBase(@NonNull final Object lock, @NonNull final OAuth2FlowState initialState, @NonNull final OAuth2FlowConfiguration configuration) {

        this.lock = lock;
        this.state = initialState;
        this.configuration = configuration;
        this.flowUtil = new FlowUtil(configuration);
    }

    /**
     * Initializes the common lock object for synchronizing state transitions and configures the flow. The initial state is set to StatelessFlowState.
     *
     * @param lock          the object to lock on.
     * @param configuration the configuration for the OAuth2 flow.
     */
    protected OAuth2FlowBase(@NonNull final Object lock, @NonNull final OAuth2FlowConfiguration configuration) {

        this(lock, new StatelessFlowState(), configuration);
    }

    /**
     * Transitions the flow to a new state. If the transition is invalid, an exception is thrown.
     *
     * @param newState the initialized new state to transition to.
     * @throws OAuth2FlowInvalidTransitionException if the class of the new state is not in the list of possible next states of the current state.
     */
    protected void transitionTo(@NonNull final OAuth2FlowState newState) throws OAuth2FlowInvalidTransitionException {

        synchronized (lock) {
            if (!state.getPossibleNextStates()
                      .contains(newState.getClass())) {
                throw new OAuth2FlowInvalidTransitionException("Invalid transition from " + state.getClass()
                                                                                                 .getSimpleName() + " to " + newState.getClass()
                                                                                                                                     .getSimpleName());
            }

            final OAuth2FlowState previousState = state;
            state = newState;

            if (previousState instanceof final ClosableState closableState) {
                closableState.close();
            }
        }
    }

    /**
     * Transitions the flow to a new state. The new state receives a ScheduledFuture that will transition the flow to a timeout state after the specified delay.
     * The ScheduledFuture is meant to be cancelled if the state is closed before the timeout expires.
     * If the transition is invalid, an exception is thrown.
     *
     * @param newState the initialized new state to transition to.
     * @param delay the duration after which the flow should transition to the timeout state.
     * @param timeoutState the state to transition to after the delay.
     * @throws OAuth2FlowInvalidTransitionException if the class of the new state is not in the list of possible next states of the current state.
     */
    protected void transitionWithTimeout(@NonNull final ExpiringState newState, @NonNull final Duration delay, @NonNull final OAuth2FlowState timeoutState) throws OAuth2FlowInvalidTransitionException {

        synchronized (lock) {
            transitionTo(newState);
            newState.setTimeout(expireAfter(delay, timeoutState));
        }
    }

    /**
     * Returns the current state of the flow.
     *
     * @return the current state of the flow.
     */
    @Contract(pure = true)
    protected @NotNull OAuth2FlowState getState() {

        return state;
    }

    private ScheduledFuture<?> expireAfter(final Duration duration, final OAuth2FlowState next) {

        final OAuth2FlowState current = state;
        return scheduler.schedule(() -> { // maybe implement a handoff to a virtual thread, so this is not blocking the single thread of the scheduler
            synchronized (lock) {
                if (state == current) // NOPMD - identity on purpose: only expire the exact state instance this timer was scheduled for
                    transitionTo(next);
            }
        }, duration.toMillis(), TimeUnit.MILLISECONDS);
    }

    @Override
    public @NotNull OAuth2AccessToken getValidAccessToken() {

        synchronized (lock) {
            if (getState() instanceof final AuthorizedState authorizedState) {
                if (authorizedState.getAccessToken()
                                   .isExpired()) {
                    refreshAccessToken();
                }
                return getAccessToken();
            } else {
                throw new OAuth2FlowWrongStateException(getState().getClass()
                                                                  .getSimpleName(), "AuthorizedState");
            }
        }
    }

    private boolean revokeToken(@NonNull final Token token) {

        if (configuration.endpoint()
                         .getRevocationEndpoint() == null) {
            throw new UnsupportedOperationException("Revocation endpoint is not supported by the provider");
        }

        final String body = HttpFormBodyBuilder.newBuilder()
                                               .addFormData("token", token.value())
                                               .addFormData("client_id", configuration.clientID())
                                               .addNullableFormData("token_type_hint", token.tokenTypeHint()
                                                                                            .orElse(null))
                                               .build();

        final HttpRequest request = flowUtil.requestBuilder(URI.create(configuration.endpoint()
                                                                                    .getRevocationEndpoint()))
                                            .POST(HttpRequest.BodyPublishers.ofString(body))
                                            .header("Content-Type", "application/x-www-form-urlencoded")
                                            .build();

        HttpResponse<String> response;
        try {
            response = configuration.advancedConfiguration()
                                    .httpClient()
                                    .send(request, BodyHandlers.ofString());
        } catch (IOException e) {
            return false;
        } catch (InterruptedException e) {
            Thread.currentThread()
                  .interrupt();
            return false;
        }

        CoreUtil.checkRequestException(response);
        return true;
    }

    /**
     * Revokes all tokens currently held by the flow using the provider's revocation endpoint as described in
     * <a href="https://www.rfc-editor.org/info/rfc7009/#section-2.1">RFC7009 Section 2.1</a>.
     * If the flow is not in a state where it holds tokens, it will return true.
     * This is because callers may not care if there was actually a revocation and
     * just want to make sure, there are no more valid tokens left.
     * <p>
     * Each revocation request contains the {@code token}, a {@code token_type_hint} if the token has one, and the
     * {@code client_id}. The client does not authenticate, so it has to identify itself as described in
     * <a href="https://www.rfc-editor.org/info/rfc7009/#section-2.1">RFC7009 Section 2.1</a>.
     *
     * @return true if no valid tokens are held by the flow after this operation, false otherwise
     * @throws UnsupportedOperationException if the revocation endpoint is not supported by the provider
     * @see <a href="https://www.rfc-editor.org/info/rfc7009/#section-2.1">RFC7009 Section 2.1</a>
     */
    @Override
    public boolean revokeTokens() {

        synchronized (lock) {
            if (getState() instanceof RefreshableState refreshableState) {
                final boolean revokedRefreshToken = revokeToken(refreshableState.refreshToken());

                return revokedRefreshToken && revokeToken(refreshableState.getAccessToken());
            } else if (getState() instanceof final AuthorizedState authorizedState) {
                return revokeToken(authorizedState.getAccessToken());
            }
            return true;
        }
    }


}
