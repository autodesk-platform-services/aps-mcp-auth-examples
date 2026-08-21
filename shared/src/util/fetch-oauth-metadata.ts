import * as oauth from "oauth4webapi";
import type { OAuthMetadata } from "@modelcontextprotocol/server";

/** Fields RFC 8414 and OpenID Connect Discovery both mark REQUIRED. */
const REQUIRED_FIELDS = ["issuer", "authorization_endpoint", "token_endpoint", "response_types_supported"] as const;

/**
 * Fetches an OpenID Connect (`algorithm: "oidc"`, the default) or OAuth 2.0
 * Authorization Server (RFC 8414, `algorithm: "oauth2"`) discovery document for
 * `issuer`, which each remote example re-publishes via `mcpAuthMetadataRouter` so MCP
 * clients can find its authorization server. The request itself - including placing
 * the `.well-known/...` suffix correctly for issuers with a path component, and
 * confirming the returned `issuer` matches what was requested - is delegated to
 * `oauth4webapi` (written by the same author as `jose`, already used elsewhere in this
 * repo). Runs at startup, so every failure names the issuer and what was wrong with it.
 */
export async function fetchOAuthMetadata(issuer: string | URL, algorithm: "oidc" | "oauth2" = "oidc"): Promise<OAuthMetadata> {
    const issuerUrl = typeof issuer === "string" ? new URL(issuer) : issuer;

    let metadata: oauth.AuthorizationServer;
    try {
        const response = await oauth.discoveryRequest(issuerUrl, { algorithm });
        metadata = await oauth.processDiscoveryResponse(issuerUrl, response);
    } catch (error) {
        throw new Error(`Could not fetch authorization server metadata for ${issuerUrl}: ${(error as Error).message}`, { cause: error });
    }

    const missing = REQUIRED_FIELDS.filter((field) => metadata[field] === undefined);
    if (missing.length > 0) {
        throw new Error(`Authorization server metadata for ${issuerUrl} is missing required field(s): ${missing.join(", ")}.`);
    }
    return metadata as unknown as OAuthMetadata;
}
