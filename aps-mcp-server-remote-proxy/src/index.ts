import express from "express";
import { getOAuthProtectedResourceMetadataUrl, hostHeaderValidation, mcpAuthMetadataRouter, requireBearerAuth } from "@modelcontextprotocol/express";
import { toNodeHandler } from "@modelcontextprotocol/node";
import { createMcpHandler } from "@modelcontextprotocol/server";
import { createApsAuthProvider, createApsToolServer, fetchOAuthMetadata, isDelegatedMode } from "@aps-mcp-auth-examples/shared";
import type { IAuthenticationProvider } from "@aps_sdk/autodesk-sdkmanager";
import { createTokenExchangeVerifier, readProxyConfig } from "./proxy.js";

const config = readProxyConfig();
const sharedApsProvider = isDelegatedMode(config.apsAuthMode) ? undefined : createApsAuthProvider();

// Confirms bearer tokens were issued by simple-oauth-proxy and resolves the caller's APS identity.
const tokenVerifier = createTokenExchangeVerifier(config, sharedApsProvider);

const app = express();
const resourceServerUrl = new URL("/mcp", config.publicUrl);

// DNS rebinding protection.
app.use(hostHeaderValidation([config.publicUrl.hostname]));

// Advertise simple-oauth-proxy as the authorization server for this MCP server.
app.use(
    mcpAuthMetadataRouter({
        oauthMetadata: await fetchOAuthMetadata(config.authProxyIssuerUrl, "oauth2"),
        resourceServerUrl,
    }),
);

// Rejects requests to /mcp that lack a valid proxy-issued bearer token.
const authMiddleware = requireBearerAuth({
    verifier: tokenVerifier,
    resourceMetadataUrl: getOAuthProtectedResourceMetadataUrl(resourceServerUrl),
});

// createMcpHandler builds a fresh server PER REQUEST. Unlike the other examples there is no
// sign-in to drive here: tokenVerifier already resolved the APS provider, so tools just use it.
const mcpHandler = createMcpHandler((ctx) => {
    const authProvider = ctx.authInfo?.extra?.authProvider;
    if (!authProvider) {
        throw new Error("Authenticated request carries no APS identity; refusing to serve a shared APS identity.");
    }
    return createApsToolServer("aps-mcp-server-remote-proxy", (handler) => handler(authProvider as IAuthenticationProvider));
});
app.all("/mcp", authMiddleware, toNodeHandler(mcpHandler));

app.listen(config.port, () => {
    console.log(`aps-mcp-server-remote-proxy listening on port ${config.port} (APS_AUTH_MODE=${config.apsAuthMode})`);
});
