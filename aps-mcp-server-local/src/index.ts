#!/usr/bin/env node

import type { CallToolResult } from "@modelcontextprotocol/server";
import { McpServer } from "@modelcontextprotocol/server";
import { serveStdio } from "@modelcontextprotocol/server/stdio";
import {
    createApsAuthProvider,
    listContentsTool,
    listProjectsTool,
    NotSignedInError,
    readApsAuthConfigFromEnv,
    ThreeLeggedAuthProvider,
} from "@aps-mcp-auth-examples/shared";
import type { IAuthenticationProvider } from "@aps_sdk/autodesk-sdkmanager";
import { beginInteractiveSignIn, type PendingSignIn } from "./login.js";

function main(): void {
    // Read auth mode + credentials from env and build the matching APS auth provider.
    const authProvider = createApsAuthProvider(readApsAuthConfigFromEnv());

    // Sign-in is lazy: triggered by the first tool call that needs it, and memoized so
    // repeated calls reuse the same link instead of starting a second flow.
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
        // 2LO/SSA providers are usable immediately; only the per-user flows need a sign-in.
        if (authProvider instanceof ThreeLeggedAuthProvider) {
            try {
                await authProvider.getAccessToken();
            } catch (error) {
                // Only a dead session warrants another sign-in; a transient failure must
                // surface as an error rather than a prompt that wouldn't fix anything.
                if (!(error instanceof NotSignedInError)) {
                    throw error;
                }
                if (!signIn) {
                    signIn = beginInteractiveSignIn(authProvider);
                    // Once this attempt settles (success or failure), allow a fresh one to start if still needed.
                    signIn
                        .then(({ ready }) => ready)
                        .catch(() => {})
                        .finally(() => (signIn = undefined));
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
}

try {
    main();
} catch (error) {
    // Config helpers throw rather than exit, so report one readable line, not a stack trace.
    console.error(error instanceof Error ? error.message : error);
    process.exit(1);
}
