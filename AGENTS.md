# AGENTS.md — StupidlySimpleOAuth2

## Git command restrictions

Agents may use Git only to view diffs with `git diff` and to check or apply patch files to the working tree with `git apply <filename>` or an equivalent patch tool.

- Keep patch application confined to working-tree files. With `git apply`, never use `--index`, `--cached`, `--3way`, or `--intent-to-add`.
- Never change the staging area (Git index), commit history, refs, stashes, Git configuration, or other Git-managed state. This prohibits commands such as `git add`, `git stash`, `git restore`, `git reset`, `git commit`, and `git checkout`.
- Apply these restrictions to scripts, aliases, hooks, and tools that invoke Git on your behalf. Leave all other Git operations to the user.

## Publishing restrictions

Agents must never publish, deploy, or upload project artifacts or releases to a remote repository, registry, or hosting service. Leave all publishing to the user.

- Never run `mvn deploy` or an equivalent Maven wrapper command, regardless of the active Maven profile, command-line flags, or expected outcome. This also applies to direct deployment or publishing goals and lifecycle phases that invoke them.
- Apply these restrictions to scripts, aliases, hooks, CI workflows, and other tools that can publish on your behalf.

## Project Overview

StupidlySimpleOAuth2 (`net.nikomitk.ssoauth2`) is a lightweight, RFC-compliant Java 21 OAuth2 client library for locally installed applications. Its only runtime dependency outside the JDK is `FasterXML/jackson` (`jackson-databind`).

### Module Structure (JPMS + Maven)

- **`core`** (`ssoauth2-client-core`, JPMS module `net.nikomitk.ssoauth2`):
  - `dto`: Endpoint metadata (`OAuth2Endpoint`), configurations (`OAuth2FlowConfiguration`), token/error responses (`OAuth2TokenResponse`, `OAuth2AccessToken`, `OAuth2ErrorResponse`, `OAuth2ErrorCode`). Opened to `com.fasterxml.jackson.databind`.
  - `flows` & `flows.types`: Flow interfaces (`OAuth2Flow`, `ResettableFlow`) and abstract state-machine base class (`OAuth2FlowBase`).
  - `states`: Base state interfaces (`OAuth2FlowState`, `AuthorizedState`, `RefreshableState`, `ClosableState`, `ExpiringState`, `StatelessFlowState`).
  - `security`: PKCE (`plain` and `S256`) implementation (`PKCE`).
  - `exception`: Standardized OAuth2 and state-machine runtime exceptions.
  - `util`: Shared HTTP, JSON, URL, form-body, and loopback server utilities (`CoreUtil`, `HttpFormBodyBuilder`, `UrlUtils`).
  - **Extensibility:** `core` intentionally exports its packages (`dto`, `flows`, `flows.types`, `states`, `security`, `exception`, `util`) and keeps most classes/interfaces non-`final` and non-`sealed` so third-party libraries and extensions can build custom OAuth2 flows, states, and configurations on top of it.
- **`public-client`** (`ssoauth2-client-public`, JPMS module `net.nikomitk.ssoauth2.pubclient`):
  - `pubclient.authcodeflow`: Authorization Code Flow with PKCE (`OAuth2AuthCodeFlow`, `OAuth2BrowserFlow`, `AuthCodeFlowConfiguration`).
  - `pubclient.authcodeflow.states`: Internal sealed state hierarchy (`AuthCodeFlowState`, `Initial`, `AwaitingAuthCode`, `AuthCodePresent`, `AccessTokenPresent`, `RefreshTokenPresent`) — **not exported** in `module-info.java`.
  - `pubclient.userpasswordflow`: Deprecated Resource Owner Password Credentials flow (`OAuth2UserPasswordFlow`).

## Build, Test, and Formatting Commands

- **Run all tests (recommended with `clean` due to JPMS `module-info.class` patching):**

  ```sh
  mvn clean test
  ```
- **Apply code formatting (Spotless + Eclipse formatter + Flexmark for Markdown):**

  ```sh
  mvn spotless:apply
  ```
- **Full verification (tests, JaCoCo coverage check, SpotBugs, Spotless, CycloneDX SBOM):**

  ```sh
  mvn clean verify
  ```
- **Generate Javadocs (requires `package` so cross-module JPMS jars exist):**

  ```sh
  mvn clean package org.apache.maven.plugins:maven-javadoc-plugin:3.12.0:javadoc
  ```
- **Run Pitest mutation testing:**

  ```sh
  mvn test-compile org.pitest:pitest-maven:mutationCoverage
  ```

> **Sandbox / Offline Note:** If running Maven in a restricted sandbox where `~/.m2/repository` is read-only, append `-o -Daether.syncContext.named.factory=noop` to Maven commands. Always include `clean` when recompiling tests after changing `core`, as incremental `testCompile` can overwrite the patched `module-info.class` without the `opens net.nikomitk.ssoauth2.dto` directive.

## Code Style & Conventions

- **Library Design Guidelines:** Where possible, follow Google's [Java Library Best Practices (JLBP)](https://jlbp.dev/) (e.g., minimizing dependencies, avoiding dependency conflicts, maintaining backwards compatibility, and keeping a small, well-defined public API surface via JPMS exports).
- **Java Version:** Java 21 (virtual threads, pattern matching for `instanceof`, record patterns, sealed interfaces).
- **Formatting:** Enforced by `spotless-maven-plugin` using `config/spotless/eclipse-java-formatter.xml` (4-space indentation, chained method calls aligned, blank line after class/method opening brace). Always run `mvn spotless:apply` after editing Java or Markdown files.
- **Imports:** Ordered in 3 groups separated by blank lines: all other imports, `javax.*`/`java.*`, and `static` imports (`,javax|java,\#`). Avoid wildcard imports.
- **`final` Modifier:** Use `final` on method parameters, local variables, and catch variables.
- **Nullability & Contracts:**
  - Use Lombok `@NonNull` on parameters and fields that require runtime null checks.
  - Use JetBrains `@NotNull`, `@Nullable`, `@Range`, `@Unmodifiable`, and `@Contract` for static analysis and return types.
- **Lombok:** Used for boilerplate reduction (`@Getter`, `@SuperBuilder`, `@Accessors(fluent = true)`, `@UtilityClass`, `@RequiredArgsConstructor`).

## Javadoc Standards

- All classes, interfaces, records, enums, constructors, and methods in **exported packages** must have Javadocs.
- Internal packages that are not exported in `module-info.java` (such as `net.nikomitk.ssoauth2.pubclient.authcodeflow.states`) do not require public API Javadocs.
- When a class or method implements a specific OAuth2 RFC section (e.g., RFC 6749, RFC 7009, RFC 7636, RFC 8252, RFC 8414, RFC 8628, RFC 9700), include an inline link (`<a href="https://www.rfc-editor.org/info/rfcXXXX/#section-Y.Z">RFCXXXX Section Y.Z</a>`) and a `@see` tag in the Javadoc.

## State Machine Design

Flows are modeled as an explicit state machine in `OAuth2FlowBase` for three main reasons:

1. **State-Scoped Data Instead of Nullable Fields:** Rather than keeping mutable, nullable fields on the flow class (such as `HttpServer`, `codeVerifier`, `authCode`, `accessToken`, or `refreshToken`) and tracking which combination is valid at a given moment, each phase of a flow is represented by its own state object/record holding only the data valid in that phase.
2. **Cross-Flow Reuse via Capability Interfaces:** Different OAuth2 grant types have different steps and state graphs, so concrete states live in their respective flow packages (e.g., `pubclient.authcodeflow.states`). `core` defines capability interfaces (`AuthorizedState`, `RefreshableState`, `ClosableState`, `ExpiringState`, `StatelessFlowState`) so `OAuth2FlowBase` can implement shared behavior (`getValidAccessToken()`, `revokeTokens()`, automatic resource cleanup on exit, and scheduled state timeouts) via pattern matching without coupling `core` to flow-specific states.
3. **Thread-Safe Transitions & Lifecycle Management:** Every state declares its valid next states via `getPossibleNextStates()`. Routing all state changes through `OAuth2FlowBase.transitionTo(...)` (and `transitionWithTimeout(...)`) under the shared `lock` prevents race conditions between caller threads, loopback HTTP redirect handlers, and timeout tasks, while ensuring `ClosableState.close()` is always called when leaving a state.

## Concurrency & Error Handling Guidelines

- **State Synchronization:** All state reads and transitions in `OAuth2FlowBase` and its subclasses must synchronize on the shared `lock` object.
- **Resource Cleanup:** States holding external resources (like `HttpServer` in `AwaitingAuthCode`) must implement `ClosableState` and `ExpiringState` so `OAuth2FlowBase.transitionTo(...)` closes them automatically on transition or timeout.
- **Interruptions:** Whenever catching `InterruptedException`, always restore the interrupt flag via `Thread.currentThread().interrupt()` before throwing `OAuth2FlowInterruptedException` or returning.
- **HTTP Error Responses:** Non-200 HTTP responses from the authorization server are checked via `CoreUtil.checkRequestException(...)`, which attempts to parse an `OAuth2ErrorResponse` (`OAuth2ErrorCode`) and throws `OAuth2RequestException`.

## Testing Guidelines

- **Frameworks:** JUnit Jupiter (JUnit 6) and OkHttp `MockWebServer` (`mockwebserver3`).
- **Coverage:** JaCoCo enforces a minimum of **50% instruction, line, and branch coverage** per module (`net.nikomitk.ssoauth2.dto.*` and `net.nikomitk.ssoauth2.exception.*` are excluded).
- **Test Style:**
  - Start and close `MockWebServer` in `@BeforeEach` / `@AfterEach`.
  - Reset flows (`flow.reset()`) in `@AfterEach` to ensure any loopback `HttpServer` is stopped.
  - Clear thread interrupt flags in a `finally { Thread.interrupted(); }` block in tests that simulate thread interruption.

