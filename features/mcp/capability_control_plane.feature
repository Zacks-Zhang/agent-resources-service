Feature: MCP capability view control plane
  A workspace exposes one immutable signed capability catalog at a time. Snapshot,
  AliasMap and a complete route overlay are published atomically behind a single
  head, and every read stays inside the authenticated caller scope.

  Scenario: Refresh publishes snapshot, alias map and overlay atomically
    Given a workspace with a bound upstream server and an active signing key
    When the capability snapshot is refreshed from the discovered catalog
    Then the head points at the new snapshot and overlay revisions
    And the snapshot digest, alias map digest and overlay digest are verifiable
    And every mapping has exactly one explicit overlay row

  Scenario: Concurrent refreshes yield a single winner
    Given two runtime instances refresh the same workspace concurrently
    When both publications commit against the same expected base
    Then exactly one head epoch advance is observed
    And the loser keeps the winner's head and can rebuild from it

  Scenario: Expected base mismatch preserves the old head
    Given a published capability view head
    When a refresh is published with a stale expected base
    Then the publication is rejected as expected base mismatch
    And the previous snapshot, alias map, overlay and head bytes are unchanged

  Scenario: Alias conflicts reject the whole publication
    Given a discovered catalog where two bindings expose the same public alias
    When the snapshot is published
    Then the publication is rejected as alias conflict
    And no snapshot, alias map or overlay bytes are written and the head is unchanged

  Scenario: Duplicate source locators reject the whole publication
    Given a discovered catalog with a duplicate locator in one binding and kind
    When the snapshot is published
    Then the publication is rejected as a duplicate source locator

  Scenario: Mapping identity survives refresh and provider revision upgrade
    Given a published mapping for one upstream capability
    When the same capability is refreshed with a newer binding revision
    Then the mapping id is unchanged
    And a changed upstream locator derives a new mapping id with a migration record

  Scenario: Binding replacement records a migration record
    Given a published mapping for one upstream capability
    When the binding is replaced by a new binding exposing the same capability
    Then a binding replacement migration from the old mapping id to the new mapping id is stored

  Scenario: Incomplete overlays are rejected
    Given a snapshot with three mappings
    When an overlay is published with a missing row, a duplicate row or a wrong count
    Then the publication is rejected as overlay incomplete

  Scenario: Overlay-only changes use the head lock and CAS
    Given a published capability view head
    When a route state change publishes a new complete overlay for the current snapshot
    Then the head epoch advances and the snapshot revision is unchanged
    And a candidate with an input revision below the applied basis is discarded
    And an identical recomputed overlay digest does not advance the head

  Scenario: Caller scope isolates every control plane read
    Given caller A and caller B have views in the same workspace id
    When caller A reads caller B's head, snapshot, overlay or cursor
    Then the result is indistinguishable from an absent view

  Scenario: Overlay-only changes do not block a snapshot refresh
    Given a published capability view head
    When an overlay-only change advances the head
    And the caller refreshes with the current snapshot revision and a stale overlay revision
    Then the refresh publishes a new snapshot on the latest overlay

  Scenario: Publication events are relayed with a fenced lease and replayed in order
    Given a published capability view head
    When the event relay claims and marks the first publication event
    Then the publication event is published and replayed in order

  Scenario: Consumers apply publication events monotonically with a durable cursor
    Given a published capability view head
    When a second publication is refreshed and the consumer applies the events in order
    Then the consumer applies both events once and persists cursor 2
    And a duplicate delivery does not reapply the event

  Scenario: Caller scope isolates control plane reads across workspaces
    Given the same caller has views in two workspaces
    When the caller reads the other workspace's head and snapshot
    Then the cross-workspace read is indistinguishable from an absent view
    And a cross-workspace write is rejected
