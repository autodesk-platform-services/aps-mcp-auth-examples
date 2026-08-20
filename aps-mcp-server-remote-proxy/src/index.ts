import express from "express";
import { getOAuthProtectedResourceMetadataUrl, mcpAuthMetadataRouter, requireBearerAuth } from "@modelcontextprotocol/express";
import { toNodeHandler } from "@modelcontextprotocol/node";
import { createMcpHandler, McpServer } from "@modelcontextprotocol/server";
import { listContentsTool, listProjectsTool } from "@aps-mcp-auth-examples/shared";
import type { IAuthenticationProvider } from "@aps_sdk/autodesk-sdkmanager";
import {
    APS_AUTH_MODE,
    APS_CLIENT_ID,
    APS_CLIENT_SECRET,
    AUTH_PROXY_INTERNAL_URL,
    AUTH_PROXY_ISSUER_URL,
    createTokenExchangeVerifier,
    PORT,
    PUBLIC_URL,
    sharedApsProvider,
} from "./proxy.js";

// Confirms bearer tokens were issued by simple-oauth-proxy and resolves the caller's APS identity.
const tokenVerifier = createTokenExchangeVerifier({
    authProxyInternalUrl: AUTH_PROXY_INTERNAL_URL,
    apsAuthMode: APS_AUTH_MODE,
    apsClientId: APS_CLIENT_ID,
    apsClientSecret: APS_CLIENT_SECRET,
    sharedApsProvider,
});

/** APS auth provider is resolved per-request by tokenVerifier - shared for 2LO/SSA, per-caller for 3LO. */
function createMcpServer(authProvider: IAuthenticationProvider): McpServer {
    const server = new McpServer({ name: "aps-mcp-server-remote-proxy", version: "0.1.0" }, { capabilities: { tools: {} } });
    server.registerTool(listProjectsTool.name, listProjectsTool.config, () => listProjectsTool.handler(authProvider));
    server.registerTool(listContentsTool.name, listContentsTool.config, (input) => listContentsTool.handler(authProvider, input));
    return server;
}

const app = express();
const resourceServerUrl = new URL(`${PUBLIC_URL}/mcp`);

// Advertise simple-oauth-proxy as the authorization server for this MCP server.
app.use(
    mcpAuthMetadataRouter({
        oauthMetadata: await fetch(`${AUTH_PROXY_ISSUER_URL}/.well-known/oauth-authorization-server`).then((r) => r.json()),
        resourceServerUrl,
        resourceName: "aps-mcp-server-remote-proxy",
    }),
);

// Rejects requests to /mcp that lack a valid proxy-issued bearer token.
const authMiddleware = requireBearerAuth({
    verifier: tokenVerifier,
    resourceMetadataUrl: getOAuthProtectedResourceMetadataUrl(resourceServerUrl),
});
// createMcpHandler builds a fresh server PER REQUEST, keyed on the authProvider tokenVerifier resolved above.
const mcpHandler = createMcpHandler((ctx) => createMcpServer(ctx.authInfo?.extra?.authProvider as IAuthenticationProvider));
app.all("/mcp", authMiddleware, toNodeHandler(mcpHandler));

app.listen(PORT, () => {
    console.log(`aps-mcp-server-remote-proxy listening on port ${PORT} (APS_AUTH_MODE=${APS_AUTH_MODE})`);
});
