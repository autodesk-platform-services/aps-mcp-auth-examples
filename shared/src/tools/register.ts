import type { CallToolResult, McpServer } from "@modelcontextprotocol/server";
import type { IAuthenticationProvider } from "@aps_sdk/autodesk-sdkmanager";
import { listContentsTool } from "./list-contents.js";
import { listProjectsTool } from "./list-projects.js";

/**
 * How a tool call gets an APS identity: run `handler` with the provider for the current
 * caller, or return something else (e.g. a sign-in link) if there isn't one yet.
 */
export type WithApsAuth = (handler: (authProvider: IAuthenticationProvider) => Promise<CallToolResult>) => Promise<CallToolResult>;

/**
 * Registers both APS tools on `server`. Every example registers them the same way and
 * differs *only* in the `withAuth` it passes - which is the whole subject of this repo.
 */
export function registerApsTools(server: McpServer, withAuth: WithApsAuth): void {
    server.registerTool(listProjectsTool.name, listProjectsTool.config, () => withAuth(listProjectsTool.handler));
    server.registerTool(listContentsTool.name, listContentsTool.config, (input) =>
        withAuth((authProvider) => listContentsTool.handler(authProvider, input)),
    );
}
