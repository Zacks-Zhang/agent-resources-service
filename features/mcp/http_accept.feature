Feature: Raw MCP HTTP Accept negotiation
  A modern MCP POST declares that the client accepts both JSON and request-level SSE.

  Background:
    Given a valid raw modern MCP HTTP request

  Scenario Outline: Both supported response media types are accepted
    Given the HTTP Accept header is "<accept>"
    When the raw HTTP binding is checked
    Then the binding is valid

    Examples:
      | accept                                                                 |
      | application/json, text/event-stream                                    |
      | text/event-stream; q=0.7, application/json; q=0.9                      |
      | APPLICATION/JSON ; q=0.4, TEXT/EVENT-STREAM ; retry=1000 ; q=0.8       |
      | application/json; profile="widget,v1"; q=0.8, text/event-stream; q=0.7 |
      | text/event-stream, application/json; charset=utf-8; q=0.25             |

  Scenario Outline: Accept must admit both supported media types
    Given the HTTP Accept header is "<accept>"
    When the raw HTTP binding is checked
    Then the binding is rejected as not acceptable

    Examples:
      | accept                                                    |
      | <absent>                                                  |
      | application/json                                          |
      | text/event-stream                                         |
      | application/xml, application/json                         |
      | application/json, text/event-stream; q=0                   |
      | application/json; q=0.0, text/event-stream; q=0.5         |
      | application/json; q=0.5, text/event-stream; q=0.000       |
      | application/json, text/event-stream; q=bogus              |
      | application/json, text/event-stream; q=-0.1               |
      | application/json, text/event-stream; q=1.1                |
      | application/json,, text/event-stream                      |
      | application/json, text/event-stream; profile="unterminated |
