Feature: Caller identity and primary authorization fence
  The identity kernel derives actor context from authenticated caller facts and a
  verified assertion. Task authorization requires a fresh, consistent primary
  fence before protected state is read or changed.

  Scenario: A caller-only request cannot promote a request hint into an actor
    Given an authenticated caller without an actor assertion
    When the request supplies end-user, agent, session, or delegation hints
    Then the actor context remains caller only
    And the hints are rejected before task lookup

  Scenario: Untrusted signing material cannot establish actor trust
    Given an authenticated caller and an actor assertion
    When the protected header or signed claims name an unregistered key or remote certificate location
    Then the assertion is rejected by the configured signature allowlist
    And no remote key material is loaded
    And malformed, deeply nested, non-finite, or not losslessly representable numeric unauthenticated payloads fail before key lookup without reflecting raw identifiers
    And signed non-NFC or lone-surrogate identifiers fail before identity digest

  Scenario: Client, session, delegation, and scope are bound end to end
    Given an authenticated caller and a validly signed actor assertion
    When any client, tenant, workspace, end-user, agent, session epoch, delegation hop, or scope differs from trusted primary facts
    Then the request is rejected before task lookup
    And two- and three-hop delegation snapshots preserve assertion order and per-hop correlation

  Scenario: Legal credential rotation preserves task ownership
    Given a task owner context with delegated authority
    When the assertion key or delegation verification key rotates without changing stable owner fields
    Then actor verification evidence changes
    And the task owner digest remains unchanged

  Scenario: Session and delegation rotation change task ownership
    Given a task owner context with delegated authority
    When the stable session epoch or ordered delegation chain changes
    Then the task owner digest changes
    And the prior task remains inaccessible to the new context

  Scenario: Actor digests are stable across independent instances
    Given equivalent actor identities are evaluated by independent kernel processes
    When verification timestamps, worker identities, and process hash seeds change
    Then the stable actor context digest is identical
    And snapshot digests are identical across independent processes
    And only verification evidence changes

  Scenario: A stale fence fails closed before task lookup
    Given an authenticated caller and an unavailable, incomplete, or inconsistent primary fence
    When the caller requests a protected task operation
    Then task lookup returns no task
    And the response is indistinguishable from an absent task
    And the operation is marked unavailable without local authorization fallback

  Scenario: A committed revocation overrides every stale local view
    Given two kernel instances observe the same caller
    And one instance has a stale positive authorization view
    When the primary commits a key, session, or delegation revocation
    Then both instances reject the next protected operation before task lookup
    And revocation delivery is not required for the decision

  Scenario: Direct session revocation rejects only the revoked session
    Given two active sessions belong to different clients of one authenticated caller
    When one session is directly revoked
    Then the revoked session receives an authentication rejection
    And the other session completes the protected operation

  Scenario: Session rotation coordinates containing @ remain unambiguous
    Given a current session whose id and epoch contain @
    When that session rotates to a new epoch
    Then the prior session receives an authentication rejection
    And the new session completes the protected operation

  Scenario: The second creation fence prevents a revoked upstream action
    Given task creation has committed an unused authorization binding
    When a revocation commits before the final creation fence
    Then no public task is created
    And no upstream task call is made
    And the unused binding cannot later authorize a send

  Scenario: Revocation and fence advancement are atomic
    Given an active key, session, or delegation fact whose revocation increments the fence
    When any revocation component or audit write fails
    Then the fact revision, revocation record, and fence epoch remain unchanged
    And no partial authorization is observable
    And exact operation replay is non-mutating while changed semantics fail with T1002

  Scenario: Rejections never expose identity secrets
    Given assertions, access tokens, private keys, and raw token identifiers containing sentinel secrets
    When verification or fence evaluation rejects the request
    Then responses, exceptions, logs, audit records, and durable evidence contain none of the raw secrets
