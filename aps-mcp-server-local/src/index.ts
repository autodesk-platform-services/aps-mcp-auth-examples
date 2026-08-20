#!/usr/bin/env node

import type { CallToolResult } from "@modelcontextprotocol/server";
import { McpServer } from "@modelcontextprotocol/server";
import { serveStdio } from "@modelcontextprotocol/server/stdio";
import { createApsAuthProvider, readApsAuthConfigFromEnv, listContentsTool, listProjectsTool } from "@aps-mcp-auth-examples/shared";
import type { IAuthenticationProvider } from "@aps_sdk/autodesk-sdkmanager";
import { beginInteractiveSignIn, type PendingSignIn, type ThreeLeggedAuthProvider } from "./login.js";

// Read auth mode + credentials from env and build the matching APS auth provider.
const config = readApsAuthConfigFromEnv();
const authProvider = createApsAuthProvider(config);

// 3LO/PKCE start out unauthenticated. Rather than blocking startup on a one-time
// browser sign-in (whose prompt, printed via console.error, is easy to miss since
// it lands in server logs instead of the conversation), sign-in is triggered lazily
// below, on the first tool call that needs it - memoized so concurrent/repeated
// calls before the user finishes reuse the same link instead of starting a new one.
let signIn: Promise<PendingSignIn> | undefined;

/**
 * For 3LO/PKCE, makes sure the user is signed in before running MCP tool handlers.
 * If not yet signed in, (re)starts the interactive sign-in flow and hands the tool
 * caller a sign-in link instead of the actual result - shown right in the conversation,
 * so the user can complete it and simply retry the tool call.
 *
 * Note: eventually this could be replaced with "URL elicitation".
 */
async function withAuth(handler: (authProvider: IAuthenticationProvider) => Promise<CallToolResult>): Promise<CallToolResult> {
    if (config.mode === "3lo" || config.mode === "pkce") {
        try {
            await authProvider.getAccessToken();
        } catch {
            if (!signIn) {
                signIn = beginInteractiveSignIn(authProvider as ThreeLeggedAuthProvider, config.callbackUrl!);
                // Once this attempt settles (success or failure), allow a fresh one to start if still needed.
                signIn.then(({ ready }) => ready).catch(() => {}).finally(() => (signIn = undefined));
            }
            const { authUrl } = await signIn;
            return { content: [{ type: "text", text: `Please sign in with your Autodesk account to continue, then try again:\n${authUrl}` }] };
        }
    }
    return handler(authProvider);
}

// Single local process talking stdio to one MCP client. No per-request auth needed.
serveStdio(() => {
    const server = new McpServer({ name: "aps-mcp-server-local", version: "0.1.0" }, { capabilities: { tools: {} } });
    server.registerTool(listProjectsTool.name, listProjectsTool.config, () => withAuth(listProjectsTool.handler));
    server.registerTool(listContentsTool.name, listContentsTool.config, (input) => withAuth((authProvider) => listContentsTool.handler(authProvider, input)));
    return server;
});
