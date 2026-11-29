Feature: ARS React application shell
  As an authorized ARS operator
  I want one React application in Portal and standalone delivery modes
  So that identity, scope, failures, tasks, and secret writes have consistent safe behavior

  Background:
    Given the application receives its session from the ARS BFF below Foundation SSO
    And the caller choices and permissions come only from that server session

  Scenario: Start standalone without inventing an identity
    Given no browser session can be verified
    When the standalone application starts
    Then it shows that Foundation SSO and the BFF are required
    And it does not create a caller from local storage or a post message

  Scenario: Keep loading and session failure inside the application shell
    Given the Foundation BFF session is pending or cannot be verified
    When the application renders loading or failure feedback
    Then the feedback remains inside the scoped .app-shell root
    And the loading layout and problem or authentication boundary retain their intended styles

  Scenario: Switch caller and rebuild the request scope
    Given the session grants access to two callers with different scopes
    When the operator switches the active caller
    Then the visible request scope is rebuilt from the selected server-authorized caller
    And later requests send the selected caller identifier for server-side authorization

  Scenario: Explain a permission denial
    Given an action is unavailable in the current caller scope
    When the common permission component renders
    Then it explains that the API still enforces authorization
    And hiding or disabling the action is not presented as a security boundary

  Scenario: Present an RFC 9457 problem
    Given the API returns a problem details response
    When the common error panel renders
    Then it shows the safe title, status, detail, request ID, and remediation
    And a missing optional problem field does not expose an exception

  Scenario: Reject malformed task data before rendering
    Given the BFF returns an optional task field with the wrong type
    When the task response is validated
    Then the client rejects the payload as a contract problem
    And the application never renders an invalid React child

  Scenario: Recognize the complete frozen task status vocabulary
    Given the BFF returns a task in any frozen status
    When the application gets or reconciles that task
    Then every status is accepted by the typed contract
    And cancel_requested is visibly rendered as cancellation pending

  Scenario: Reject duplicate caller scopes
    Given the BFF repeats a scope in CallerAccess.scopes
    When the session contract is validated
    Then the client rejects the session as a contract problem
    And caller controls are not rendered with duplicate scope keys

  Scenario: Reconcile an unknown task outcome
    Given a task has status outcome_unknown
    When the common task card renders
    Then it uses a dedicated unknown-outcome state
    And it offers a reconciliation action without automatically replaying the operation
    And a second sequential task query completes independently of the first

  Scenario: Write a secret without reading it back
    Given an operator can replace a secret reference
    When the operator submits a new value
    Then the password field and React state are cleared before the write request settles
    And pending, success, and failure states never restore the plaintext
    And caller switching is disabled while the write is pending
    And the password field and form cannot start a duplicate write
    And a previous connection-test result is invalidated when a new write starts
    And connection testing is disabled while the write is pending
    And a write cannot start while a connection test is pending
    And the form save control is disabled while a connection test is pending
    And the original editor remains mounted to show success, error, or unknown outcome
    And a 5xx secret write response remains outcome_unknown
    And a contract-invalid 2xx secret write response remains outcome_unknown
    And a native AbortError during the PUT remains outcome_unknown in the UI
    And an unknown secret write cannot be submitted again before a caller or session remount
    And running a connection test does not clear an unknown-write warning
    And caller switching is restored after the write settles
    And the value is sent only in the write request
    And the editor shows only validated reference metadata
    And the client rejects unknown fields and invalid reference, revision, or timestamp values

  Scenario: Show only a redacted connection test
    Given a secret reference has a connection test
    When the test completes
    Then the UI accepts only a redacted result with an allow-listed outcome
    And the checkedAt value must be a complete RFC 3339 calendar date-time
    And lowercase t/z and arbitrary fractional precision are accepted
    And leap second 60 is accepted only when its offset converts to UTC 23:59:60
    And a non-leap-second :60 value is a contract problem for task, secret metadata, and connection-test timestamps
    And empty, date-only, timezone-free, hour-24, invalid-calendar, and non-string values become contract problems rather than success
    And it never renders provider credentials or token material
    And a transport failure is not described as an unknown secret write
    And a read-only probe transport failure remains safe to retry

  Scenario: Use one application for both delivery modes
    Given the same React entry is built for standalone WebUI and Portal remote
    When both builds complete
    Then each manifest identifies the same application entry
    And only the Portal build publishes a locked-version Module Federation remoteEntry
    And every distributed application selector is confined below .app-shell
    And a real host records unchanged computed styles before and after remote load, mount, and unmount
    And Chromium enters through production main.tsx and the built remoteEntry in desktop and mobile viewports
