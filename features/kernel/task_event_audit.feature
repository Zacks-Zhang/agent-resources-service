Feature: Durable task, event, and audit kernel
  Scenario: A replaced worker cannot write with a stale lease
    Given a queued task and two workers sharing PostgreSQL
    When the first worker loses its lease and the second worker acquires the task
    Then every stale first-worker write is fenced
    And only the second worker can complete the task

  Scenario: An uncertain external attempt is reconciled instead of replayed
    Given a worker has committed authorization to send an external attempt
    When the worker disappears before recording the outcome
    Then a successor records outcome_unknown without authorizing another send
    And reconciliation appends independent resolution evidence

  Scenario: A consumer repairs a gap before applying events
    Given a durable aggregate with consecutive events 1 and 2
    When event 2 is delivered before event 1
    Then the consumer persists a gap without applying event 2
    When replay returns events 1 and 2
    Then the consumer applies each event once in sequence
    And repeated delivery after a lost acknowledgement has no second effect

  Scenario: Task and event records commit atomically with local audit
    Given a caller creating a task with an initial domain event
    When any part of the combined transaction fails
    Then no task, event, outbox publication, or success audit is visible
    And retained audit links the caller, task, event, and revisions without secrets
