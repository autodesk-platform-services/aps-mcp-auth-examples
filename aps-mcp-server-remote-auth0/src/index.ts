import express from "express";
import { getOAuthProtectedResourceMetadataUrl, hostHeaderValidation, mcpAuthMetadataRouter, requireBearerAuth } from "@modelcontextprotocol/express";
import { toNodeHandler } from "@modelcontextprotocol/node";
import { createMcpHandler, McpServer } from "@modelcontextprotocol/server";
import { readApsAuthConfigFromEnv, required, requireUrl, validateNumber, listContentsTool, listProjectsTool } from "@aps-mcp-auth-examples/shared";
import type { IAuthenticationProvider } from "@aps_sdk/autodesk-sdkmanager";
import { createApsSignInRelay, createTokenVerifier, fetchOAuthMetadata } from "./auth0.js";

// Fail fast if the server can't build valid Auth0/self URLs below.
const AUTH0_DOMAIN = required(process.env, "AUTH0_DOMAIN");
const PORT = process.env.PORT ? validateNumber(process.env.PORT, "PORT") : 8081;

// PUBLIC_URL is a full base URL, including scheme (e.g. https://your-server.example.com,
// or http://localhost:8081 for local development). Auth0's API Identifier (audience) is
// derived from it as <PUBLIC_URL>/mcp, so it must match exactly.
const publicUrl = requireUrl(process.env, "PUBLIC_URL");
const ALLOWED_HOSTS = [publicUrl.hostname];

const AUTH0_ISSUER = `https://${AUTH0_DOMAIN}/`;
const MCP_SERVER_NAME = "APS MCP Server (Auth0)";
const MCP_SERVER_URL = new URL("/mcp", publicUrl);
const AUTH0_AUDIENCE = MCP_SERVER_URL.toString();

const tokenVerifier = createTokenVerifier(AUTH0_ISSUER, AUTH0_AUDIENCE);
const { withAps, callbackRouter } = createApsSignInRelay(readApsAuthConfigFromEnv());

/** One MCP server instance per Layer-1 (Auth0) user `sub`, so its tool calls resolve to that user's APS identity. */
function createMcpServer(sub: string) {
    const server = new McpServer({ name: MCP_SERVER_NAME, version: "0.1.0" }, { capabilities: { tools: {} } });
    const withAuth = <T>(handler: (authProvider: IAuthenticationProvider) => Promise<T>) => withAps(sub, handler);
    server.registerTool(listProjectsTool.name, listProjectsTool.config, () => withAuth(listProjectsTool.handler));
    server.registerTool(listContentsTool.name, listContentsTool.config, (input) => withAuth((authProvider) => listContentsTool.handler(authProvider, input)));
    return server;
}

const app = express();

// DNS rebinding protection.
app.use(hostHeaderValidation(ALLOWED_HOSTS));

// Advertise Auth0 as the authorization server for this MCP server, so MCP clients
// can discover it and obtain Auth0-issued access tokens for /mcp.
app.use(
    mcpAuthMetadataRouter({
        oauthMetadata: await fetchOAuthMetadata(AUTH0_ISSUER),
        resourceServerUrl: MCP_SERVER_URL,
        resourceName: MCP_SERVER_NAME,
    }),
);

// Handles the out-of-band APS sign-in flow for 3LO callers.
app.use(callbackRouter);

// Rejects requests to /mcp that lack a valid Auth0-issued bearer token.
const authMiddleware = requireBearerAuth({
    verifier: tokenVerifier,
    resourceMetadataUrl: getOAuthProtectedResourceMetadataUrl(MCP_SERVER_URL),
});

// createMcpHandler builds a fresh server PER REQUEST (no session), keyed only on
// the Layer-1-validated caller (ctx.authInfo, set by tokenVerifier above).
const mcpHandler = createMcpHandler((ctx) => createMcpServer(ctx.authInfo?.extra?.sub as string));
app.all("/mcp", authMiddleware, toNodeHandler(mcpHandler));

app.listen(PORT, () => {
    console.log(`MCP server listening on port ${PORT}`);
});
