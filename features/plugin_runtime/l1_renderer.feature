Feature: Killable L1 YAML and Jinja rendering
  The renderer validates declarative template input in disposable worker process groups.
  Wall-clock, resource, framing, and queue limits fail closed without affecting other calls.

  Scenario: A reviewed JSON-compatible template renders in an isolated worker
    Given an L1 renderer with default limits
    When a template consumes JSON input
    Then the rendered result contains the expected escaped values

  Scenario: YAML alias and depth budgets reject adversarial structures
    Given an L1 renderer with small YAML budgets
    When YAML exceeds an alias, expansion, or depth budget
    Then parsing fails as resource exhausted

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
    Then the operating system terminates or rejects the probe

  Scenario: A crashed worker is isolated from later requests
    Given an active L1 render worker
    When the worker process group receives SIGKILL
    Then the call fails as worker crashed and a new instance still renders

  Scenario: Queue backpressure is bounded and a failed request does not poison isolation
    Given an L1 renderer with one active worker and one queue slot
    When more requests contend while the active worker is running
    Then excess requests fail as resource exhausted without blocking another renderer
