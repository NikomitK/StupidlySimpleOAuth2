---
name: rfc-test
description: "Write or review Java unit tests that check this OAuth2 client's compliance with specific RFC requirements (MUST/SHOULD/MAY conformance tests, RFCxxxxTest classes). Use when asked to add, change, audit, or review RFC compliance or conformance tests, or tests that cite an RFC section."
---

# RFC compliance tests

Use the writing workflow when asked to add or change tests. Use the review workflow when asked to assess existing tests.

Read RFCs from `RFCs/rfc<number>.txt` at the repository root when available. Otherwise, read the published text directly from the [RFC Editor](https://www.rfc-editor.org/). Check the RFC's errata and "Updated by" notes, because a later RFC may change the requirement (for example, RFC 9700 updates RFC 6749 guidance).

## Where tests live

Each RFC has a class named `RFC<number>Test` in the module whose code it exercises:

- `core/src/test/java/net/nikomitk/ssoauth2/rfc/` for utilities, DTOs, PKCE, metadata, token parsing, and other flow-independent behavior.
- `public-client/src/test/java/net/nikomitk/ssoauth2/pubclient/rfc/` for flow behavior (authorization code flow, refresh, revocation, loopback redirect handling).

Some RFCs have a class in both modules (for example RFC 6749, 7009, 7636). Put each test in the module that contains the code under test. Find or create the class there. Follow an existing class in the same package as the template for fixtures and style.

## Principles

- **One obligation per test.** Check one independently testable RFC obligation per test method. Use multiple assertions when they establish the same obligation. If the client can violate one obligation while satisfying another, use separate methods, even when they share an RFC section or fixture. For example, check the token request's HTTP method and content type in separate methods.
- **Compliance only.** Implement only RFC compliance tests. Tests and assertions for library-specific behavior are out of scope. If you identify a possible library-specific test case, briefly describe it in your final response and leave its implementation to the user.
- **Cover each distinct condition.** Cover each condition that changes whether the obligation applies or what the client must do. Include explicit RFC exceptions and test both sides of any protocol boundary that changes the expected behavior. Use representative inputs when the RFC treats them alike. Parameterize cases that share the same setup and assertion logic.
- **Allow what the RFC allows.** If the RFC allows multiple outcomes, the test must allow them too.
- **Normative strength decides the test** (keywords per BCP 14, RFC 2119 and RFC 8174):
  - `MUST`, `MUST NOT`, `REQUIRED`, `SHALL`, `SHALL NOT`: assert strictly.
  - `SHOULD`, `SHOULD NOT`, `RECOMMENDED`: test the recommended behavior when the library implements it, and cite the keyword. Do not test the "valid reasons to ignore" path unless the library documents that choice. If the library deliberately deviates, report it instead of asserting.
  - `MAY`, `OPTIONAL`: never assert that the client does or does not use the option. Only assert that the client behaves correctly when the option is used, and that it tolerates the server's choice.
  - Where the RFC uses BCP 14, its keywords carry their defined meanings only in uppercase. Ordinary prose, including lowercase "must" or "should", can still state a requirement. Use the RFC's stated conventions and the surrounding text to determine whether the passage specifies behavior and how strongly it does so.
  - Informational RFCs (for example RFC 6819, a threat model) have few normative statements. Test only a concrete, observable mitigation the client is expected to implement. Cite the section and say in the Javadoc that the text is informational.
- **Keep it simple.** Use the fewest requests, mocks, and assertions that reach the condition. Do not add helper layers for a single test.
- **Follow the repository's test conventions** (see `AGENTS.md`): start and close `MockWebServer` (`mockwebserver3`) in `@BeforeEach` / `@AfterEach`; call `flow.reset()` in `@AfterEach`; clear the interrupt flag in `finally { Thread.interrupted(); }` in tests that simulate interruption; use JUnit Jupiter; use `final` on parameters and locals.
- **Do not weaken a correct test.** If a test fails because the client is wrong, keep the test (see step 8 below).

## Writing the test

1. Read the RFC section and the surrounding text needed to interpret it. You may run `just download-rfcs` to fetch the local reference set listed in `RFCs/rfc-numbers.txt`.
2. Select one requirement that applies to the OAuth client behavior under test. Identify who the requirement governs, when it applies, and what the RFC requires, prohibits, recommends, or permits. Use the surrounding text to capture conditions or exceptions.

   Positive example: RFC 6749 §6 lets the authorization server choose whether to issue a new refresh token. To test the client's obligation when the server does issue one, have the mock server return a replacement token. Then assert that the client sends the replacement on its next refresh request.

   Negative example: RFC 6749 §6 says the refresh request's scope `MUST NOT` include a scope not originally granted. Drive a refresh after a grant of `read write`. Accept an omitted `scope` or a scope whose tokens are all in the original grant. For example, `read` is permitted and `read admin` violates the requirement.

3. Create the test method with a descriptive name that states the expected behavior, for example `codeWithoutTheExpectedStateCannotBeExchanged` in `public-client/.../RFC9700Test.java` or `refreshKeepsTheOldTokenUntilTheServerRotatesIt` in `public-client/.../RFC6749Test.java`.
4. Start the Javadoc with the RFC number and exact section (`RFC XXXX – §Y.Z`) or appendix (`RFC XXXX – Appendix A.1`). If the requirement spans sections, list each one on the first line, separated by commas. In the next paragraph, quote the relevant RFC text and wrap normative keywords in `<strong>` tags. Use a separate paragraph to explain any applicable condition from surrounding text or how the requirement applies to the fixture. Test Javadocs do not need the `<a href>` and `@see` links that `AGENTS.md` requires for production code.

   For example, `refreshScopeCannotExceedTheGrantReturnedAtIssuance` uses this Javadoc.

   ```java
   /**
    * RFC 6749 – §6
    * <p>“The requested scope <strong>MUST NOT</strong> include any scope not originally granted by the resource owner,
    * and if omitted is treated as equal to the scope originally granted by the resource owner.”</p>
    * <p>The original grant contains only {@code read}, so the refresh request may omit {@code scope} or explicitly
    * request {@code read}.</p>
    */
   ```

5. Write the test body, applying the principles above.
6. Run the affected tests with the Maven guidance in `AGENTS.md`. Always include `clean` (JPMS `module-info.class` patching), and add the offline flags when the sandbox needs them. Use the fully qualified name to limit the run to the new class, for example `mvn clean test -Dtest=net.nikomitk.ssoauth2.pubclient.rfc.RFC6749Test -Dsurefire.failIfNoSpecifiedTests=false`. If it fails, check the RFC, fixture, inputs, and assertions to determine whether the failure comes from the test, the client, or the test environment. Fix test or fixture errors and rerun.
7. Run `mvn spotless:apply` after editing Java files.
8. Preserve assertions that accurately express the RFC requirement. If the test confirms a client defect, keep the failing test and report its file and line, the RFC section, the expected behavior, and what the client actually did. Leave production code unchanged unless the user asks for a fix. Say plainly that a failing test is expected and that `mvn clean verify` will fail until the client is fixed. Add `@Disabled` only if the user asks. If a tooling or environment issue prevents verification, report the blocker.
9. Run PIT once the tests needed for the mutation run pass. Scope the run to the new test class and the production classes it exercises. From the repository root, this example uses `RFC7636Test` to mutate `PKCE` in `core`.

   ```sh
   mvn -pl core clean test-compile org.pitest:pitest-maven:mutationCoverage \
     -DtargetTests=net.nikomitk.ssoauth2.rfc.RFC7636Test \
     -DtargetClasses=net.nikomitk.ssoauth2.security.PKCE
   ```

   For another test, replace `core` with the module containing the test, `targetTests` with the fully qualified test class, and `targetClasses` with the fully qualified production classes to mutate (comma-separated for multiple classes).

   Use the plain `AGENTS.md` command only when the user wants a full run. PIT is required whenever the tests pass, unless a failing RFC test (step 8) blocks it. In that case, report the limitation and skip PIT.

### Mutation testing

- **Relevance.** A mutant is relevant if its change could make the client violate the cited requirement under a condition that the test should cover. Inspect the affected behavior, including helpers it calls. For example, a mutant that leaves the old refresh token in use after the server returns a replacement is relevant to RFC 6749 §6. The overall mutation score does not determine whether this test covers its requirement.
- **What to fix.** Strengthen the test when a relevant surviving or uncovered mutant exposes a missing case or a weak assertion. Apply step 8 to any client defect discovered during mutation testing.
- **Evidence.** A suite-wide kill shows that at least one test detects the mutant. Credit the RFC test itself only if PIT names that test method as the killing test or a focused run limited to that method kills the mutant. If the suite kills the mutant and attribution is unclear, make a focused run when practical. Otherwise, check the RFC test's assertions and report that the suite detects the mutant and the RFC test's contribution is unverified.
- **When to stop.** Stop once every relevant mutant has been accounted for under these rules, or once the remaining relevant behavior cannot be assessed with PIT or covered by an in-scope test change. After any focused run needed for attribution, rerun only after a specific test improvement or a recoverable tooling fix. If PIT generates no relevant mutants, skips the affected code (for example `exception.*` and `dto.*`, which the PIT config excludes), or cannot complete, report that limitation and any unresolved relevant mutants. A passing JUnit run alone does not establish mutation coverage.

## Reviewing existing tests

During a review, leave source files, tests, configuration, and local RFC references untouched unless the user asks for changes. You may run the affected tests and let Maven produce normal build output such as files under `target/`. If a local RFC copy is missing, read it directly from the RFC Editor without saving a copy in the repository or running `just download-rfcs`.

1. Read the cited section and enough surrounding text to confirm the requirement's actor, conditions, and normative strength. Check that the citation and any quotation match the behavior the test claims to cover. Check errata and "Updated by" notes for superseded text, and flag a citation to a section that does not exist or has been replaced. Flag an unverified citation if the source is unavailable.
2. Read the test and its fixture helpers. Check that the setup reaches the condition in the RFC and that the assertions would fail if the client violated the requirement. Flag assertions that reject behavior the RFC permits (including `MAY` options and `SHOULD` exceptions), or fixtures that can make the test pass without exercising the client behavior.
3. Use the principles above (one obligation per test, case coverage, normative strength) to identify missing cases and tests that bundle several obligations. Run the affected tests when execution would help confirm a finding, using the repository's Maven guidance in `AGENTS.md`.
4. Report actionable findings in this format, ordered by severity:

   - **File:line** of the test.
   - **RFC section** and normative keyword.
   - **Type:** test gap, overconstrained assertion, wrong citation, or suspected client bug.
   - **Problem:** the behavior the test misses or overconstrains.
   - **Suggested correction.**

   Distinguish gaps in the test from evidence of a client compliance bug. State what you ran or could not verify.
