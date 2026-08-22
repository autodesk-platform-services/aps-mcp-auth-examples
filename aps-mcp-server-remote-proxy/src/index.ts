import express from "express";
import { getOAuthProtectedResourceMetadataUrl, hostHeaderValidation, mcpAuthMetadataRouter, requireBearerAuth } from "@modelcontextprotocol/express";
import { toNodeHandler } from "@modelcontextprotocol/node";
import { createMcpHandler, McpServer } from "@modelcontextprotocol/server";
import { fetchOAuthMetadata, registerApsTools } from "@aps-mcp-auth-examples/shared";
import type { IAuthenticationProvider } from "@aps_sdk/autodesk-sdkmanager";
import { createTokenExchangeVerifier, readProxyConfig } from "./proxy.js";

const MCP_SERVER_NAME = "aps-mcp-server-remote-proxy";

async function main(): Promise<void> {
    const config = readProxyConfig();

    // Confirms bearer tokens were issued by simple-oauth-proxy and resolves the caller's APS identity.
    const tokenVerifier = createTokenExchangeVerifier(config);

    const app = express();
    const resourceServerUrl = new URL("/mcp", config.publicUrl);

    // DNS rebinding protection.
    app.use(hostHeaderValidation([config.publicUrl.hostname]));

    // Advertise simple-oauth-proxy as the authorization server for this MCP server.
    app.use(
        mcpAuthMetadataRouter({
            oauthMetadata: await fetchOAuthMetadata(config.authProxyIssuerUrl, "oauth2"),
            resourceServerUrl,
            resourceName: MCP_SERVER_NAME,
        }),
    );

    // Rejects requests to /mcp that lack a valid proxy-issued bearer token.
    const authMiddleware = requireBearerAuth({
        verifier: tokenVerifier,
        resourceMetadataUrl: getOAuthProtectedResourceMetadataUrl(resourceServerUrl),
    });
    // createMcpHandler builds a fresh server PER REQUEST. Unlike the other examples there is
    // no sign-in to drive here: tokenVerifier already resolved the APS provider (shared for
    // 2LO/SSA, the exchanged per-user token for 3LO/PKCE), so tools can just use it.
    const mcpHandler = createMcpHandler((ctx) => {
        const authProvider = ctx.authInfo?.extra?.authProvider as IAuthenticationProvider;
        const server = new McpServer({ name: MCP_SERVER_NAME, version: "0.1.0" }, { capabilities: { tools: {} } });
        registerApsTools(server, (handler) => handler(authProvider));
        return server;
    });
    app.all("/mcp", authMiddleware, toNodeHandler(mcpHandler));

    app.listen(config.port, () => {
        console.log(`${MCP_SERVER_NAME} listening on port ${config.port} (APS_AUTH_MODE=${config.apsAuthMode})`);
    });
}

main().catch((error) => {
    // Config and discovery failures throw, so report one readable line, not a rejection trace.
    console.error(error instanceof Error ? error.message : error);
    process.exit(1);
});
