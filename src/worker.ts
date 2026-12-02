// mcp-auth.example.com — the SINGLE consolidated OAuth 2.1 Authorization Server
// for the MCP fleet.
//
// This Worker is the sole token issuer. Every Resource-Server (RS) Worker in the
// fleet (the fleet’s resource-server Workers) advertises THIS host in its
// /.well-known/oauth-protected-resource (authorization_servers) and validates the
// opaque tokens this issuer mints by binding the SAME shared OAUTH_KV namespace.
// The RS workers stop being issuers; they become validate-only proxies.
//
// Login is NOT a shared password. /authorize trusts the Cloudflare Access identity
// the edge injects (Cf-Access-Authenticated-User-Email) and auto-approves the grant
// for the single allowed operator. The edge CF Access *identity* app on the
// /authorize path is what authenticates the human in the browser; this Worker only
// reads the resulting header. Anyone reaching /authorize WITHOUT that header (i.e.
// not via the Access challenge) is rejected.
//
// There is no MCP API surface on this host; use the authorization-server role.

import { OAuthAuthorizationServer } from "@cloudflare/workers-oauth-provider";
import { handleAuthorize, type Env } from "./authorize";
import { healthBody } from "./health";

const authorizationServer = new OAuthAuthorizationServer<Env>({
  issuer: "https://mcp-auth.example.com",
  // Public-edition example. List each resource server's exact advertised resource
  // URI here before deploying a fork; existing grant audiences must match.
  resources: ["https://resource.example.com"],
  authorizeEndpoint: "/authorize",
  tokenEndpoint: "/token",
  clientRegistrationEndpoint: "/register",
  scopesSupported: ["mcp"],
  accessTokenTTL: 3600,
  refreshTokenTTL: 60 * 60 * 24 * 30,
});

export default {
  async fetch(request: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
    const url = new URL(request.url);

    if (url.pathname === "/health") {
      return Response.json(healthBody(env));
    }

    if (url.pathname === "/authorize") {
      return handleAuthorize(request, {
        ...env,
        OAUTH_PROVIDER: authorizationServer.getOAuthApi(env),
      });
    }

    return authorizationServer.fetch(request, env, ctx);
  },
};
