Feature: Vendored MCP license governance
  Frozen MCP protocol assets remain attributable to their upstream releases.

  Scenario: Vendored licenses match the pinned upstream bytes
    Given the MCP protocol assets are frozen at commit "5f5440bb26a62e2cf3440b92da5a667efa03b267"
    And the Tasks extension is frozen at commit "cc9aaac1047a9440b07486e38f37060bbebeef4c"
    When the vendored license copies are checked
    Then both copies match their pinned SHA256 digests byte for byte
    And the third-party notice records each source path and digest

  Scenario: Third-party scope does not relicense project code
    Given the repository root is licensed under MIT
    When the protocol and repository documentation describe vendored assets
    Then the root license does not override upstream terms
    And the documentation directs readers to the third-party notice
    And the notice does not claim to relicense upstream or project code
