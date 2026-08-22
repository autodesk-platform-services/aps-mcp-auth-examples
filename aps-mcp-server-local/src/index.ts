#!/usr/bin/env node

import type { CallToolResult } from "@modelcontextprotocol/server";
import { McpServer } from "@modelcontextprotocol/server";
import { serveStdio } from "@modelcontextprotocol/server/stdio";
import {
    createApsAuthProvider,
    NotSignedInError,
    readApsAuthConfigFromEnv,
    registerApsTools,
    ThreeLeggedAuthProvider,
    type WithApsAuth,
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
    const withAuth: WithApsAuth = async (handler: (authProvider: IAuthenticationProvider) => Promise<CallToolResult>) => {
        // 2LO/SSA providers are usable immediately; only the per-user flows need a sign-in.
        if (authProvider instanceof ThreeLeggedAuthProvider) {
            try {
                await authProvider.getAccessToken();
            } catch (error) {
                // Only a missing/dead APS session warrants a sign-in prompt; anything
                // else is a real failure and should surface as one.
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
    };

    // Single local process talking stdio to one MCP client. No per-request auth needed.
    serveStdio(() => {
        const server = new McpServer({ name: "aps-mcp-server-local", version: "0.1.0" }, { capabilities: { tools: {} } });
        registerApsTools(server, withAuth);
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
