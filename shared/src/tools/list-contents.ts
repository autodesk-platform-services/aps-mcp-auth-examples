import { z } from "zod";
import { DataManagementClient } from "@aps_sdk/data-management";
import type { IAuthenticationProvider } from "@aps_sdk/autodesk-sdkmanager";

const inputSchema = z.object({
    hubId: z.string().nonempty().describe('The ID of the hub the project belongs to (as returned by "list-projects").'),
    projectId: z.string().nonempty().describe('The ID of the project to list contents of (as returned by "list-projects").'),
    folderId: z.string().optional().describe("The URN of the folder to list contents of. Omit to list the project's top-level folders."),
});
type ListContentsInput = z.infer<typeof inputSchema>;

/**
 * Lists a project's top-level folders (when `folderId` is omitted) or a specific folder's
 * contents. A pure function of `authenticationProvider`, so any auth pattern can call it.
 */
async function listContents(authenticationProvider: IAuthenticationProvider, input: ListContentsInput) {
    const { hubId, projectId, folderId } = input;
    const client = new DataManagementClient({ authenticationProvider });

    const entries = folderId
        ? ((await client.getFolderContents(projectId, folderId)).data ?? [])
        : ((await client.getProjectTopFolders(hubId, projectId)).data ?? []);

    const result = entries.map((entry) => {
        // Folders expose `attributes.name`, items expose `attributes.displayName`.
        const attributes = entry.attributes as { name?: string; displayName?: string } | undefined;
        return {
            id: entry.id,
            type: entry.type,
            name: attributes?.displayName ?? attributes?.name,
        };
    });

    return {
        content: [{ type: "text" as const, text: JSON.stringify(result, null, 2) }],
    };
}

/** Bundles the name, config, and handler of `list-contents` - all a server needs to register it. */
export const listContentsTool = {
    name: "list-contents",
    config: {
        title: "List APS project contents",
        description: "Lists the top-level folders of an APS project, or the contents (subfolders and items) of a specific folder within it.",
        inputSchema,
        annotations: { readOnlyHint: true },
    },
    handler: listContents,
};
