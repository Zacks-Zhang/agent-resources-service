# ARS Web Application

U01 provides one React application shell for two delivery modes and a small set of shared safety components. It does not contain the Skill, MCP, Knowledge, Ontology, Memory, Provider, or full access-management pages assigned to later slices.

## Requirements

- Node.js 22.12 or newer
- npm 11
- Foundation OIDC SSO and an ARS BFF for a real browser session

## Install and develop

From the repository root:

    cd web
    npm ci
    npm run dev

The standalone route calls the same-origin GET /api/v1/ui/session endpoint. The BFF must establish the user's Foundation session, derive authorized callers and scopes, and reauthorize every API request. The web application does not accept a tenant or caller posted by its host as an authorization fact.

For a browser-only component verification, start Vite and open /harness.html. That page is an explicit fixture harness under tests/common; it is not a production SSO implementation and is not built into either production delivery.

## Checks

    npm run lint
    npm run typecheck
    npm run test
    npm run build
    npm run test:browser

The browser check writes screenshots to a temporary directory by default so a clean clone remains clean. To keep review evidence in an explicit location:

    WP253_EVIDENCE_DIR=/absolute/path/to/outputs npm run test:browser

npm run build creates both products and checks that their Vite manifests use the same src/app/main.tsx entry:

- dist/standalone: independent WebUI, including index.html
- dist/portal: Portal remote, including index.html, remoteEntry.js, and the same application entry

@module-federation/vite is pinned in both package.json and package-lock.json. The Portal build exposes ./App as agentResources. A Portal host must still obtain ARS identity through its backend integration; it must not send a trusted caller through postMessage. App styles are scoped below the application root, and the standalone body marker is set only by main.tsx, so importing ./App does not restyle the Portal host document.

## Security behavior

- Caller options and scopes come from the BFF session. Switching caller rebuilds the request context and sends X-ARS-Caller-Id; the server remains the final authorization boundary.
- RFC 9457 application/problem+json responses become a typed problem object with safe fallbacks. Task views validate `updatedAt`, `summary`, `requestId`, and safe integer `revision` values before they reach React rendering.
- outcome_unknown is a distinct task state. Its reconciliation action does not automatically replay the original side effect.
- Secret writes clear the password DOM and React state before awaiting the PUT; pending, success, and failure states never restore plaintext. Runtime guards reject unknown fields and enforce non-empty references, positive integer revisions, and RFC 3339 timestamps.
- Caller switching is temporarily disabled while a secret PUT is pending. The original editor remains mounted so success, problem, and unknown-outcome feedback stays visible; switching is restored when the request settles.
- Pending writes disable repeat submission and connection testing; a pending connection test also blocks writes. Starting a rewrite invalidates the previous probe result; connection-test state is independent from write errors, so a later probe cannot erase an unresolved unknown-write warning.
- Connection tests accept only a redacted, allow-listed outcome with a valid RFC 3339 `checkedAt`; invalid or missing timestamps are contract problems and never displayed as success. No raw provider message is rendered.
- A connection-test transport failure has `outcomeUnknown=false` and is described as a retryable read-only probe that did not modify the secret reference. A secret PUT transport failure or 5xx response remains `outcomeUnknown=true`; classification is explicit business semantics rather than HTTP method.
- Browser controls can be hidden or disabled for usability, but they are never described as security enforcement.

## OpenAPI types

The narrow U01 browser contract is checked in at src/api/openapi.json. Regenerate its types with:

    npm run generate:api

The full backend OpenAPI document, Foundation SDK conformance, Portal host signing and version checks, real RLS behavior, provider endpoints, production deployment, and U02-U04 pages are UNCOVERED by this slice.
