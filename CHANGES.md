# Changes

## 2026-12-02

- Migrate the provider 1.4 upgrade to the authorization-server role, keeping
  the existing endpoints and declaring the public example resource explicitly.
  Keep explicit-resource authorization required even when the provider can
  infer its sole configured resource.
- Add a local workerd flow test with disposable KV and pull-request CI for
  typechecking and tests, so a dependency upgrade cannot pass only CodeQL
  while leaving the entrypoint unusable. Deployment stays manual.

## 2026-11-19

- Pair Wrangler 4.155.0 with Workers types 5.20261029.1, satisfying its
  optional v5 peer requirement so a clean npm install can validate the
  upgrade without bypassing dependency checks.

## 2026-09-08

- Added a manual-only GitHub Actions deployment workflow for the fleet OAuth
  authorization server. It runs tests and type checks, deploys with source
  provenance, and verifies both the authorization server and Nexus resource
  server health endpoints.
- Kept deployment behind `workflow_dispatch`; pushes to the default branch do
  not deploy this high-blast authentication surface.
- Reused the existing shared Cloudflare deploy credential for the
  repository secret. No Cloudflare token was minted, rotated, or committed.

Runner-Attribution: codex
