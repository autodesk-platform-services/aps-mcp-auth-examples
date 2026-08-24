import * as oauth from "oauth4webapi";
import type { OAuthMetadata } from "@modelcontextprotocol/server";

/**
 * Fetches the OpenID Connect (`"oidc"`, the default) or OAuth 2.0 (RFC 8414, `"oauth2"`)
 * discovery document for `issuer`, which the remote examples re-publish to MCP clients.
 */
export async function fetchOAuthMetadata(issuer: string | URL, algorithm: "oidc" | "oauth2" = "oidc"): Promise<OAuthMetadata> {
    const issuerUrl = new URL(issuer);
    try {
        const response = await oauth.discoveryRequest(issuerUrl, {
            algorithm,
            // Allow plain HTTP issuers (e.g. `http://localhost`) during local development/testing.
            [oauth.allowInsecureRequests]: issuerUrl.hostname === "localhost" || issuerUrl.hostname === "127.0.0.1",
        });
        return (await oauth.processDiscoveryResponse(issuerUrl, response)) as unknown as OAuthMetadata;
    } catch (error) {
        throw new Error(`Could not fetch authorization server metadata for ${issuerUrl}: ${(error as Error).message}`, { cause: error });
    }
}
