import { AuthenticationClient, Scopes } from "@aps_sdk/authentication";
import type { IAuthenticationProvider } from "@aps_sdk/autodesk-sdkmanager";
import { DEFAULT_SCOPES, EXPIRY_SAFETY_MARGIN_MS } from "./constants.js";

/**
 * 2LO (client credentials): a single, app-wide APS identity with no association
 * with any individual Autodesk user. Good for automation that only needs access
 * to resources the application itself (not a specific user) can see.
 */
export class AppAuthProvider implements IAuthenticationProvider {
    private readonly client = new AuthenticationClient();
    private cached: { accessToken: string; expiresAt: number } | undefined;

    constructor(
        private readonly clientId: string,
        private readonly clientSecret: string,
    ) {}

    async getAccessToken(scopes: string[] = DEFAULT_SCOPES): Promise<string> {
        // Hold on to the token and re-request it shortly before it expires. A production
        // provider would also key the cache by scope and share one in-flight request between
        // concurrent callers; here every call asks for the same DEFAULT_SCOPES.
        if (!this.cached || this.cached.expiresAt <= Date.now()) {
            const token = await this.client.getTwoLeggedToken(this.clientId, this.clientSecret, scopes as Scopes[]);
            this.cached = {
                accessToken: token.access_token,
                expiresAt: Date.now() + token.expires_in * 1000 - EXPIRY_SAFETY_MARGIN_MS,
            };
        }
        return this.cached.accessToken;
    }
}
