import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { fileURLToPath } from "node:url";
import { build } from "esbuild";
import { Miniflare } from "miniflare";

// Run the actual bundled entrypoint and installed provider in workerd, with
// disposable local KV. No deployed Worker or real credentials are involved.
const { outputFiles } = await build({
  entryPoints: [fileURLToPath(new URL("../src/worker.ts", import.meta.url))],
  bundle: true,
  write: false,
  format: "esm",
  external: ["cloudflare:workers"],
  target: "es2022",
});
const mf = new Miniflare({
  cf: false,
  telemetry: { enabled: false },
  enableDevRegistry: false,
  workers: [{
    config: {
      name: "oauth-test",
      compatibilityDate: "2026-06-01",
      compatibilityFlags: ["nodejs_compat"],
      manifest: {
        mainModule: "worker.js",
        modules: { "worker.js": { type: "esm", contents: outputFiles[0].text } },
      },
      env: { OAUTH_KV: { type: "kv", id: "local-oauth-test" } },
    },
  }],
});
const issuer = "https://mcp-auth.example.com";
const resource = "https://resource.example.com";
const redirectUri = "https://client.example/callback";
const verifier = "local-test-pkce-verifier-with-at-least-43-characters";

try {
  const metadataResponse = await mf.dispatchFetch(`${issuer}/.well-known/oauth-authorization-server`);
  assert.equal(metadataResponse.status, 200);
  const metadata = await metadataResponse.json();
  assert.equal(metadata.issuer, issuer);
  assert.equal(metadata.authorization_endpoint, `${issuer}/authorize`);
  assert.equal(metadata.token_endpoint, `${issuer}/token`);
  assert.equal(metadata.registration_endpoint, `${issuer}/register`);
  assert.equal((await mf.dispatchFetch(`${issuer}/health`)).status, 200);
  assert.equal((await mf.dispatchFetch(`${issuer}/__noapi`)).status, 404);
  assert.equal((await mf.dispatchFetch(`${issuer}/.well-known/oauth-protected-resource`)).status, 404);

  const registration = await mf.dispatchFetch(`${issuer}/register`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      redirect_uris: [redirectUri],
      token_endpoint_auth_method: "none",
      grant_types: ["authorization_code", "refresh_token"],
      response_types: ["code"],
    }),
  });
  assert.equal(registration.status, 201);
  const { client_id: clientId } = await registration.json();
  const authorizationUrl = new URL(`${issuer}/authorize`);
  authorizationUrl.search = new URLSearchParams({
    client_id: clientId,
    redirect_uri: redirectUri,
    response_type: "code",
    scope: "mcp",
    state: "local-test-state",
    code_challenge: createHash("sha256").update(verifier).digest("base64url"),
    code_challenge_method: "S256",
    resource,
  }).toString();
  const headers = { "Cf-Access-Authenticated-User-Email": "operator@example.com" };

  for (const audience of [null, "https://unlisted.example.com"]) {
    const url = new URL(authorizationUrl);
    if (audience === null) url.searchParams.delete("resource");
    else url.searchParams.set("resource", audience);
    const refused = await mf.dispatchFetch(url, { headers, redirect: "manual" });
    assert.equal(refused.status, 400);
    assert.equal((await refused.json()).error, "invalid_target");
  }
  const unauthenticated = await mf.dispatchFetch(authorizationUrl, { redirect: "manual" });
  assert.equal(unauthenticated.status, 403);
  const authorized = await mf.dispatchFetch(authorizationUrl, { headers, redirect: "manual" });
  assert.equal(authorized.status, 302);
  const callback = new URL(authorized.headers.get("Location"));
  assert.equal(callback.origin + callback.pathname, redirectUri);
  assert.equal(callback.searchParams.get("state"), "local-test-state");
  assert.equal(callback.searchParams.get("iss"), issuer);
  const exchange = await mf.dispatchFetch(`${issuer}/token`, {
    method: "POST",
    body: new URLSearchParams({
      grant_type: "authorization_code", client_id: clientId,
      redirect_uri: redirectUri, code: callback.searchParams.get("code"),
      code_verifier: verifier, resource,
    }),
  });
  assert.equal(exchange.status, 200);
  const tokens = await exchange.json();
  assert.equal(typeof tokens.access_token, "string");
  assert.equal(typeof tokens.refresh_token, "string");
  assert.equal(tokens.resource, resource);

  // An unregistered audience must neither rotate nor consume this grant.
  for (const [audience, status] of [["https://unlisted.example.com", 400], [resource, 200]]) {
    const refresh = await mf.dispatchFetch(`${issuer}/token`, {
      method: "POST",
      body: new URLSearchParams({
        grant_type: "refresh_token", client_id: clientId,
        refresh_token: tokens.refresh_token, resource: audience,
      }),
    });
    assert.equal(refresh.status, status);
    const body = await refresh.json();
    if (status === 400) assert.equal(body.error, "invalid_target");
    else assert.equal(body.resource, resource);
  }
  console.log("worker integration tests passed");
} finally {
  await mf.dispose();
}
