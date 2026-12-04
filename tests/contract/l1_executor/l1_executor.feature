Feature: Bounded L1 REST execution
  Declarative L1 profiles expose only reviewed request and response fields.

  Scenario: Generic REST fixture has a narrow contract
    Given the generic REST fixture manifest
    Then it exposes only the reviewed operation and output fields

  Scenario: A private DNS answer is denied
    Given a L1 endpoint allowlist with a resolver returning a private address
    Then the target is rejected before any HTTP request
