import * as oauth from "oauth4webapi";
import type { OAuthMetadata } from "@modelcontextprotocol/server";

/**
 * Fetches the OpenID Connect (`"oidc"`, the default) or OAuth 2.0 Authorization Server
 * (RFC 8414, `"oauth2"`) discovery document for `issuer`, which each remote example
 * re-publishes via `mcpAuthMetadataRouter` so MCP clients can find its authorization
 * server. Delegated to `oauth4webapi`, which places the `.well-known/...` suffix
 * correctly for issuers that have a path component and checks that the returned
 * `issuer` matches the one requested. Runs at startup, so failures name the issuer.
 */
export async function fetchOAuthMetadata(issuer: string | URL, algorithm: "oidc" | "oauth2" = "oidc"): Promise<OAuthMetadata> {
    const issuerUrl = new URL(issuer);
    try {
        const response = await oauth.discoveryRequest(issuerUrl, { algorithm });
        return (await oauth.processDiscoveryResponse(issuerUrl, response)) as unknown as OAuthMetadata;
    } catch (error) {
        throw new Error(`Could not fetch authorization server metadata for ${issuerUrl}: ${(error as Error).message}`, { cause: error });
    }
}
