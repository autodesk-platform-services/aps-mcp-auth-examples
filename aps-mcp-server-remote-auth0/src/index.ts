import express from "express";
import { getOAuthProtectedResourceMetadataUrl, hostHeaderValidation, mcpAuthMetadataRouter, requireBearerAuth } from "@modelcontextprotocol/express";
import { toNodeHandler } from "@modelcontextprotocol/node";
import { createMcpHandler, McpServer } from "@modelcontextprotocol/server";
import {
    fetchOAuthMetadata,
    listContentsTool,
    listProjectsTool,
    readApsAuthConfigFromEnv,
    requireEnv,
    requireNumber,
    requireUrl,
} from "@aps-mcp-auth-examples/shared";
import type { IAuthenticationProvider } from "@aps_sdk/autodesk-sdkmanager";
import { createApsSignInRelay, createTokenVerifier } from "./auth0.js";

const MCP_SERVER_NAME = "APS MCP Server (Auth0)";

async function main(): Promise<void> {
    const AUTH0_DOMAIN = requireEnv(process.env, "AUTH0_DOMAIN");
    const PORT = requireNumber(process.env, "PORT", 8081);

    // Full base URL with scheme. Auth0's API Identifier (audience) is derived from it as
    // <PUBLIC_URL>/mcp, so it must match exactly.
    const publicUrl = requireUrl(process.env, "PUBLIC_URL");

    const AUTH0_ISSUER = `https://${AUTH0_DOMAIN}/`;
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
    app.use(hostHeaderValidation([publicUrl.hostname]));

    // Advertise Auth0 as the authorization server for this MCP server, so MCP clients
    // can discover it and obtain Auth0-issued access tokens for /mcp.
    app.use(
        mcpAuthMetadataRouter({
            oauthMetadata: await fetchOAuthMetadata(`${AUTH0_ISSUER}.well-known/openid-configuration`),
            resourceServerUrl: MCP_SERVER_URL,
            resourceName: MCP_SERVER_NAME,
        }),
    );

    // Handles the out-of-band APS sign-in flow for 3LO/PKCE callers.
    app.use(callbackRouter);

    // Rejects requests to /mcp that lack a valid Auth0-issued bearer token.
    const authMiddleware = requireBearerAuth({
        verifier: tokenVerifier,
        resourceMetadataUrl: getOAuthProtectedResourceMetadataUrl(MCP_SERVER_URL),
    });

    // createMcpHandler builds a fresh server PER REQUEST (no session), keyed only on
    // the Layer-1-validated caller (ctx.authInfo, set by tokenVerifier above).
    const mcpHandler = createMcpHandler((ctx) => {
        const sub = ctx.authInfo?.extra?.sub;
        // Unreachable: createTokenVerifier already rejects such tokens.
        if (typeof sub !== "string" || sub.length === 0) {
            throw new Error("Authenticated request carries no subject; refusing to serve a shared APS identity.");
        }
        return createMcpServer(sub);
    });
    app.all("/mcp", authMiddleware, toNodeHandler(mcpHandler));

    app.listen(PORT, () => {
        console.log(`MCP server listening on port ${PORT}`);
    });
}

main().catch((error) => {
    // Config and discovery failures throw, so report one readable line, not a rejection trace.
    console.error(error instanceof Error ? error.message : error);
    process.exit(1);
});
