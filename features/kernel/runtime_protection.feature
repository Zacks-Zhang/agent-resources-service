Feature: Partitioned runtime protection
  Scenario: A saturated caller cannot exhaust another caller or domain
    Given independent caller and domain partitions with bounded bulkheads
    When one caller saturates every capacity and waiter of its partition
    Then the saturated partition reports queue_full
    And another caller and another domain continue without waiting

  Scenario: Partition admission is bounded and fair
    Given a partition bulkhead with one execution slot and two waiter slots
    When two callers contend for the same partition while cancellation and deadlines occur
    Then waiters are admitted in arrival order at most once
    And the waiter bound is never exceeded
    And cancellation and release leave no in-flight slot or waiter behind

  Scenario: A slow consumer applies bounded backpressure
    Given a stream queue with bounded item and waiter capacity
    When a producer bursts while the consumer is slow
    Then excess puts fail explicitly without growing memory
    And a timed out or cancelled put leaves no waiter behind

  Scenario: PostgreSQL is the quota source of truth
    Given PostgreSQL quota facts and an optional volatile accelerator
    When concurrent workers reserve against one window and one worker crashes
    Then committed charges plus active reservations never exceed the quota
    And accelerator state never replaces the authoritative database decision
    And an expired in-flight reservation recovers as outcome_unknown and is charged

  Scenario: Runtime observations are bounded and redacted
    Given a safe observability adapter and inputs containing credentials and user content
    When successes, failures, cancellations, rejections, and outcome_unknown are recorded
    Then metric labels contain only the fixed low-cardinality allowlist
    And tokens, secrets, authorization values, cookies, prompts, documents, and user content never appear
    And outcome_unknown is never counted as success

  Scenario: Observation pressure cannot fail a resource call
    Given a full bounded observation buffer
    When more runtime observations arrive
    Then the resource call remains successful
    And only the bounded dropped counter increases

  Scenario: Slow and hung observation sinks cannot block resource calls
    Given an observability adapter with blocking metric and log sinks
    When a protected call records observations while a heartbeat runs
    Then record calls return within the nonblocking budget
    And the event loop heartbeat advances while the sinks remain blocked
    When both observation queues fill past their bounds
    Then overflow observations are classified as queue_full drops
    When the blocking sinks are released
    Then queued observations drain and bounded shutdown completes

  Scenario: A cancelled sink error is isolated from dispatcher shutdown
    Given metric and log sinks fail their first write with asyncio.CancelledError
    When a later observation is enqueued
    Then the first failures are classified as sink-error drops
    And the later observations drain and worker shutdown succeeds

  Scenario: Observation payloads enforce exact controlled types
    Given dataclass subclasses attempt to attach credential and prompt fields
    When those subclasses are submitted as metric or log observations
    Then every submission is rejected before reaching a sink
    And no sensitive field appears in the observation payload

  Scenario: Quota guard shutdown fences observer scheduling
    Given quota reserve is blocked inside the store
    When the guard is closed before the reserve returns
    Then the in-flight reserve cannot schedule an accelerator observer
    And observer flush converges and later reserves fail closed

  Scenario: Operations runbook starts PostgreSQL before integration and waits for readiness
    Given the operations runbook has an executable clean-environment sequence
    When its commands are inspected as a static documentation contract
    Then PostgreSQL starts before the first integration command
    And readiness uses a bounded retry loop that fails with diagnostics

  Scenario: Migration runbook documents container and host network namespaces
    Given the operations runbook contains container and host migration commands
    When the migration examples are inspected as static documentation
    Then container examples target container port 5432
    And host examples use the mapped host port
    And the runbook states the expected already-applied output
