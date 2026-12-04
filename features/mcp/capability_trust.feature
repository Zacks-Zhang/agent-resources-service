Feature: MCP capability view signing key trust
  Snapshot trust is a versioned, append-only fact chain. Only an ACTIVE key signs,
  RETIRING only verifies inside its validity window, and REVOKED is permanent.

  Scenario: Key states gate signing and verification
    Given an ACTIVE, a RETIRING and a REVOKED signing key
    When a snapshot is signed or verified with each key
    Then only the ACTIVE key may sign a new snapshot
    And the RETIRING key verifies only inside its validity window
    And the REVOKED key verifies nothing

  Scenario: Revocation is immediate and irreversible
    Given a snapshot signed by an ACTIVE key
    When that key is revoked
    Then the head reports the view as unusable
    And the same key id cannot be revived or reused
    And the previously written snapshot bytes are unchanged

  Scenario: Recovery requires a new key, a new snapshot and a new overlay
    Given a revoked signing key and an unusable view
    When only a new key is created, or only the head pointer is moved
    Then the view remains unusable
    When a new ACTIVE key re-signs the catalog into a new snapshot with a complete overlay and CAS
    Then the new view becomes usable

  Scenario: Key events share the key transaction and replay in order
    Given a signing key state change
    When the change commits
    Then a signing key event is committed in the same transaction
    And replay returns contiguous revisions with duplicate and late events ignored
    And a gap pauses derivation and fails closed until replay closes it
    And the consumer cursor persists across processes

  Scenario: Local trust epochs invalidate derived caches and cursors
    Given a head verification result, a discover cache entry and a keyset cursor bound to a key epoch
    When a higher key revision or a REVOKED event is observed
    Then the process switches to a new trust epoch in one critical section
    And the old cache entries are rejected before they can be read
    And the old cursor returns capability view changed
    And an unconfirmable key state fails closed

  Scenario: Management endpoints enforce caller scope and CAS semantics
    Given a management caller authenticated for one workspace
    When the caller refreshes snapshots with a stale If-Match base
    Then the response is 409 with a stable error code
    When the caller supplies availability conclusions in a refresh request
    Then the request is rejected without accepting client availability
    And a long refresh returns 202 with a task id and Location

  Scenario: Head and view diagnostics expose trust facts
    Given a published capability view
    When an authorized management caller reads the head or a pinned view
    Then the response includes digests, input revisions and key state
    And a revoked key yields usable false
