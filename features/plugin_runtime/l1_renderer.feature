Feature: Killable L1 YAML and Jinja rendering
  The renderer validates declarative template input in disposable worker process groups.
  Wall-clock, resource, framing, and queue limits fail closed without affecting other calls.

  Scenario: A reviewed JSON-compatible template renders in an isolated worker
    Given an L1 renderer with default limits
    When a template consumes JSON input
    Then the rendered result contains the expected escaped values

  Scenario: YAML alias budget rejects a real alias expansion
    Given an L1 renderer with small YAML budgets
    When YAML applies more aliases than allowed
    Then parsing fails as resource exhausted

  Scenario: YAML depth budget rejects nested containers
    Given an L1 renderer with small YAML budgets
    When YAML exceeds the container depth budget
    Then parsing fails as resource exhausted

  Scenario: Alias-expanded YAML traversal is a resource limit
    Given an L1 renderer with default limits
    When YAML expands aliases beyond the Python recursion depth
    Then parsing fails as resource exhausted and renderer resources are clean

  Scenario: Quoted merge marker is legal JSON-compatible YAML
    Given an L1 renderer with default limits
    When YAML uses a quoted merge marker as a value and key
    Then parsing preserves both quoted strings literally

  Scenario: Server-side template injection is rejected before rendering
    Given an L1 renderer with default limits
    When a template attempts Python object access
    Then compilation fails as invalid config

  Scenario: Output over limit kills the render worker
    Given an L1 renderer with a small output budget
    When a rendered document exceeds the output budget
    Then rendering fails as resource exhausted and no worker remains active

  Scenario: CPU and memory limits terminate sandbox probes on Linux
    Given a Linux worker with renderer resource limits
    When a sandbox probe exceeds CPU limits
    And a sandbox probe exceeds memory limits
    Then each probe reports its specific resource exhausted cause

  Scenario: Verified PID1 reaper enables leader-child cleanup
    Given a Linux runtime with a verified PID1 reaper
    And a worker leader that forks a child inheriting stdout and exits
    When the renderer deadline expires
    Then the descendant and process group are gone

  Scenario: A crashed worker is isolated from later requests
    Given an active L1 render worker
    When the worker process group receives SIGKILL
    Then the call fails as worker crashed and a new instance still renders

  Scenario: Queue backpressure is bounded and a failed request does not poison isolation
    Given an L1 renderer with one active worker and one queue slot
    When more requests contend while the active worker is running
    Then excess requests fail as resource exhausted without blocking another renderer

  Scenario: Amplifying Jinja operations are rejected before render
    Given an L1 renderer with default limits
    When a template requests multiplication or an amplifying filter
    Then the amplifying constructs are rejected as invalid config

  Scenario: Linux sandbox installation failure is unavailable
    Given a Linux sandbox initializer that cannot install required controls
    When a parse request reaches the worker
    Then the worker returns unavailable without executing the operation

  Scenario: Filter block is rejected before amplifying output
    Given an L1 renderer with a one KiB output budget
    When a filter block wraps a high-cardinality loop
    Then compilation fails as invalid config before render

  Scenario: Final part framing respects the eight KiB wire limit
    Given a request writer that records source and JSON parts
    When legal non-ASCII source and escaped control-character JSON are written
    Then every source or JSON payload part is at most eight KiB
    And the Unicode source and control-character render result are preserved

  Scenario: Deep Jinja expression recursion is a stable configuration error
    Given a Jinja expression depth boundary
    When expressions with 50 and 75 parenthesis pairs are compiled
    Then the 50-level expression compiles and the 75-level expression is invalid config

  Scenario: Linux without a verified PID1 reaper fails closed before spawn
    Given a Linux runtime without a verified PID1 reaper
    When a marker worker request is submitted
    Then the request is unavailable before the marker worker can run
    And the marker remains absent with the FD baseline restored and close remains idempotent

  Scenario: Mutable PID1 names cannot impersonate a reaper
    Given a Linux PID1 process whose mutable name claims init but whose executable is Python
    When a marker worker request is submitted
    Then the request is unavailable before the marker worker can run
    And the marker remains absent with the FD baseline restored and close remains idempotent

  Scenario: Expired and cancelled queue entries release their live slots
    Given an L1 renderer with one active worker and a short queue deadline
    When a queued request expires or is cancelled before admission
    Then another eligible request uses the released queue capacity

  Scenario: Renderer limits preserve stricter inherited soft limits
    Given inherited soft limits are stricter than renderer caps
    When the renderer applies its resource limits
    Then every inherited soft limit remains unchanged

  Scenario: Missing execution deadline cannot spawn or leak a worker
    Given a direct renderer execution job without an execution deadline
    When the supervisor attempts execution
    Then execution fails before spawning and leaves no process, task, or pipe behind

  Scenario: Slow PID1 revalidation cannot cross the execution deadline and spawn
    Given PID1 identity revalidation crosses a short execution deadline
    When the admitted renderer job attempts execution
    Then unrelated coroutines stay responsive while execution times out before spawning
    And no process, task, pipe, or FD remains after the timeout

  Scenario: PID1 revalidation before the deadline still executes
    Given PID1 identity revalidation finishes before the execution deadline
    When the admitted renderer job attempts execution
    Then the admitted renderer job returns its parse result

  Scenario: Trusted launcher supplies root PID1 identity to a non-root service
    Given root Linux PID1 and a launcher target UID 1000 GID 1000
    When the trusted launcher starts a renderer service
    Then the non-root service parses YAML with a launcher-bound identity and no child remains

  Scenario: Trusted launcher monitor detects a PID1 executable change
    Given a trusted launcher identity monitor bound to docker-init
    When PID1 changes executable identity without changing namespace or starttime
    Then the launcher monitor rejects the cached identity as unavailable

  Scenario: Active close preserves a continuously reused process group
    Given a renderer consumer owns cleanup while PGID 4242 remains reused
    When concurrent and repeated close calls wait for consumer cleanup
    Then close makes no stale PGID calls and does not expose cleanup errors

  Scenario: Active close has one consumer-owned reap
    Given an active renderer whose consumer owns process cleanup
    When two close calls run concurrently
    Then close waits for the consumer without touching a reused PGID

  Scenario: Slow capability detection cannot cross the renderer context entry deadline
    Given Linux capability detection is slower than the renderer wall deadline
    When entering the renderer async context
    Then context entry times out responsively without spawning a worker

  Scenario: Slow namespace ownership scans cannot block the event loop
    Given a deliberately slow execution namespace scanner
    When cleanup waits for execution namespace membership
    Then heartbeat timers and concurrent cleanup remain responsive
    And the scanner is deadline bounded and reaped

  Scenario: Cancelling close does not cancel its shutdown owner
    Given renderer cleanup paused before kill
    When the first close is cancelled and a second close retries
    Then the same shutdown owner completes kill and reap before references clear

  Scenario: Corrupt worker Unicode is rejected at the IPC boundary
    Given corrupt workers emit unpaired surrogate result and chunk frames
    When public parse and render operations decode those frames
    Then both operations fail as worker crashed and valid Unicode remains accepted

  Scenario: Fixed Python and dense JSON keep renderer setup bounded
    Given the repository requires a fixed system-preferred Python distribution
    When a legal dense JSON input near one mebibyte is serialized
    Then Linux exposes the real pidfd and memfd APIs with bounded parts and drains

  Scenario: Worker exit wins while a descendant keeps stdout open
    Given a killed worker whose descendant keeps stdout open
    When renderer IPC waits for a first completion
    Then the exchange reports worker exit without waiting for stdout EOF

  Scenario: Trusted launcher accepts PID1 starttime zero
    Given a trusted launcher identity for systemd PID1 starttime zero
    When the launcher reconstructs the cached capability
    Then the full executable identity remains ready
