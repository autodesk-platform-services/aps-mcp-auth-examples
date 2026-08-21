import { AuthenticationClient, Scopes } from "@aps_sdk/authentication";
import type { IAuthenticationProvider } from "@aps_sdk/autodesk-sdkmanager";
import { DEFAULT_SCOPES, EXPIRY_SAFETY_MARGIN_MS } from "./three-legged-auth-provider.js";

/**
 * 2LO (client credentials): a single, app-wide APS identity with no association
 * with any individual Autodesk user. Good for automation that only needs access
 * to resources the application itself (not a specific user) can see.
 */
export class AppAuthProvider implements IAuthenticationProvider {
    private readonly client = new AuthenticationClient();
    // Caches the in-flight promise, not the token, so concurrent calls share one request.
    private readonly cache = new Map<string, Promise<{ accessToken: string; expiresAt: number }>>();

    constructor(
        private readonly clientId: string,
        private readonly clientSecret: string,
    ) {}

    async getAccessToken(scopes: string[] = DEFAULT_SCOPES): Promise<string> {
        const cacheKey = [...scopes].sort().join("+");
        const cached = this.cache.get(cacheKey);
        if (cached) {
            const entry = await cached.catch(() => undefined);
            if (entry && entry.expiresAt > Date.now() + EXPIRY_SAFETY_MARGIN_MS) {
                return entry.accessToken;
            }
        }

        const pending = this.fetchToken(scopes);
        this.cache.set(cacheKey, pending);
        // Don't cache a failure.
        pending.catch(() => {
            if (this.cache.get(cacheKey) === pending) {
                this.cache.delete(cacheKey);
            }
        });
        return (await pending).accessToken;
    }

    private async fetchToken(scopes: string[]): Promise<{ accessToken: string; expiresAt: number }> {
        const token = await this.client.getTwoLeggedToken(this.clientId, this.clientSecret, scopes as Scopes[]);
        return { accessToken: token.access_token, expiresAt: Date.now() + token.expires_in * 1000 };
    }
}
