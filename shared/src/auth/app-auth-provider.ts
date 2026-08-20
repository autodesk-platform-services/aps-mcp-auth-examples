import { AuthenticationClient, Scopes } from "@aps_sdk/authentication";
import type { IAuthenticationProvider } from "@aps_sdk/autodesk-sdkmanager";

const DEFAULT_SCOPES: Scopes[] = [Scopes.DataRead];

// Refresh a bit before actual expiry to avoid handing out a token that expires mid-request.
const EXPIRY_SAFETY_MARGIN_MS = 60_000;

/**
 * 2LO (client credentials): a single, app-wide APS identity with no association
 * with any individual Autodesk user. Good for automation that only needs access
 * to resources the application itself (not a specific user) can see.
 */
export class AppAuthProvider implements IAuthenticationProvider {
    private readonly client = new AuthenticationClient();
    private readonly cache = new Map<string, { accessToken: string; expiresAt: number }>();

    constructor(
        private readonly clientId: string,
        private readonly clientSecret: string,
    ) {}

    async getAccessToken(scopes: string[] = DEFAULT_SCOPES): Promise<string> {
        const cacheKey = [...scopes].sort().join("+");
        const cached = this.cache.get(cacheKey);
        if (cached && cached.expiresAt > Date.now() + EXPIRY_SAFETY_MARGIN_MS) {
            return cached.accessToken;
        }
        const token = await this.client.getTwoLeggedToken(this.clientId, this.clientSecret, scopes as Scopes[]);
        const entry = { accessToken: token.access_token, expiresAt: Date.now() + token.expires_in * 1000 };
        this.cache.set(cacheKey, entry);
        return entry.accessToken;
    }
}
