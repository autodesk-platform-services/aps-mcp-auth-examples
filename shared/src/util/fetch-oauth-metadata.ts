import type { OAuthMetadata } from "@modelcontextprotocol/server";

/** Fields RFC 8414 and OpenID Connect Discovery both mark REQUIRED. */
const REQUIRED_FIELDS = ["issuer", "authorization_endpoint", "token_endpoint", "response_types_supported"] as const;

/**
 * Fetches an OAuth/OIDC discovery document, which each remote example re-publishes via
 * `mcpAuthMetadataRouter` so MCP clients can find its authorization server. Runs at
 * startup, so every failure names the URL and what was wrong with it.
 */
export async function fetchOAuthMetadata(url: string | URL): Promise<OAuthMetadata> {
    let response: Response;
    try {
        response = await fetch(url);
    } catch (error) {
        throw new Error(`Could not reach the authorization server at ${url}: ${(error as Error).message}`, { cause: error });
    }
    if (!response.ok) {
        throw new Error(`Authorization server metadata at ${url} returned HTTP ${response.status}.`);
    }

    let metadata: Record<string, unknown>;
    try {
        metadata = (await response.json()) as Record<string, unknown>;
    } catch (error) {
        throw new Error(`Authorization server metadata at ${url} is not valid JSON.`, { cause: error });
    }

    const missing = REQUIRED_FIELDS.filter((field) => metadata[field] === undefined);
    if (missing.length > 0) {
        throw new Error(`Authorization server metadata at ${url} is missing required field(s): ${missing.join(", ")}.`);
    }
    return metadata as OAuthMetadata;
}
