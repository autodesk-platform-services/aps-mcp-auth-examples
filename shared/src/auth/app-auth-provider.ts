import { AuthenticationClient, Scopes } from "@aps_sdk/authentication";
import type { IAuthenticationProvider } from "@aps_sdk/autodesk-sdkmanager";
import { LRUCache } from "lru-cache";
import { DEFAULT_SCOPES, EXPIRY_SAFETY_MARGIN_MS } from "./three-legged-auth-provider.js";

/**
 * 2LO (client credentials): a single, app-wide APS identity with no association
 * with any individual Autodesk user. Good for automation that only needs access
 * to resources the application itself (not a specific user) can see.
 */
export class AppAuthProvider implements IAuthenticationProvider {
    private readonly client = new AuthenticationClient();
    // Keyed by sorted scope string. lru-cache's fetch() dedupes concurrent calls for the
    // same key (so they share one token request) and, by default, drops the entry if
    // fetchMethod rejects, so a failed request is never cached. `options.ttl` is set
    // per-entry below from the token's own `expires_in`, minus a safety margin.
    private readonly cache = new LRUCache<string, string, string[]>({
        max: 10,
        ttl: EXPIRY_SAFETY_MARGIN_MS,
        ttlAutopurge: true,
        fetchMethod: async (_cacheKey, _staleValue, { context: scopes, options }) => {
            const token = await this.client.getTwoLeggedToken(this.clientId, this.clientSecret, scopes as Scopes[]);
            options.ttl = token.expires_in * 1000 - EXPIRY_SAFETY_MARGIN_MS;
            return token.access_token;
        },
    });

    constructor(
        private readonly clientId: string,
        private readonly clientSecret: string,
    ) {}

    async getAccessToken(scopes: string[] = DEFAULT_SCOPES): Promise<string> {
        const cacheKey = [...scopes].sort().join("+");
        // fetchMethod above always resolves to a string; it only returns undefined on
        // an aborted fetch, which never happens here (no AbortSignal is ever passed).
        return (await this.cache.fetch(cacheKey, { context: scopes })) as string;
    }
}
