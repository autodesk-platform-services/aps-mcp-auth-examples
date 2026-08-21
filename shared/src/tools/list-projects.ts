import { DataManagementClient } from "@aps_sdk/data-management";
import type { IAuthenticationProvider } from "@aps_sdk/autodesk-sdkmanager";

/**
 * Lists every hub the given APS identity can see, and every project within each
 * hub. Pure function of `authenticationProvider` - safe to call directly from a
 * tool handler regardless of which auth pattern (2LO/3LO/PKCE/SSA) is in use.
 *
 * Reads only the first page of each response and fans out over hubs without a
 * concurrency cap; see "A note on scope" in the root README.
 */
async function listProjects(authenticationProvider: IAuthenticationProvider) {
    const client = new DataManagementClient({ authenticationProvider });
    const hubs = (await client.getHubs()).data ?? [];

    const result = await Promise.all(
        hubs.map(async (hub) => ({
            hubId: hub.id,
            hubName: hub.attributes?.name,
            projects: ((await client.getHubProjects(hub.id!)).data ?? []).map((project) => ({
                projectId: project.id,
                projectName: project.attributes?.name,
            })),
        })),
    );

    return {
        content: [{ type: "text" as const, text: JSON.stringify(result, null, 2) }],
    };
}

/**
 * Bundles the name, config, and handler of the `list-projects` tool - the only
 * symbol an MCP server needs to import to register it.
 */
export const listProjectsTool = {
    name: "list-projects",
    config: {
        title: "List APS projects",
        description: "Lists the Autodesk Platform Services (APS) hubs accessible to the current APS identity, together with the projects available in each hub.",
        annotations: { readOnlyHint: true },
    },
    handler: listProjects,
};
