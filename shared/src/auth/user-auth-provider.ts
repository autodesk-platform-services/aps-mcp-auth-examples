import { AuthenticationClient, ResponseType, Scopes, type ThreeLeggedToken } from "@aps_sdk/authentication";
import type { IAuthenticationProvider } from "@aps_sdk/autodesk-sdkmanager";

const DEFAULT_SCOPES: Scopes[] = [Scopes.DataRead];

// Refresh a bit before actual expiry to avoid handing out a token that expires mid-request.
const EXPIRY_SAFETY_MARGIN_MS = 60_000;

interface StoredToken {
    accessToken: string;
    refreshToken: string;
    obtainedAt: number;
    expiresInSeconds: number;
}

/**
 * 3LO: an APS identity tied to one signed-in Autodesk user. Unlike
 * `AppAuthProvider`/`ServiceAuthProvider`, this provider starts out unauthenticated —
 * callers must drive the user through `generateAuthUrl()` -> browser consent ->
 * `exchangeCode()` once before `getAccessToken()` will succeed. After that, the access
 * token is refreshed automatically as needed.
 */
export class UserAuthProvider implements IAuthenticationProvider {
    private readonly client = new AuthenticationClient();
    private token: StoredToken | undefined;

    constructor(
        private readonly clientId: string,
        private readonly clientSecret: string,
        private readonly redirectUri: string,
    ) {}

    /** Builds the URL the end user must visit to sign in and grant consent. */
    generateAuthUrl(scopes: string[] = DEFAULT_SCOPES, state?: string): string {
        return this.client.authorize(this.clientId, ResponseType.Code, this.redirectUri, scopes as Scopes[], { state });
    }

    /** Exchanges the authorization code received on the redirect callback for tokens. */
    async exchangeCode(code: string): Promise<void> {
        const token = await this.client.getThreeLeggedToken(this.clientId, code, this.redirectUri, {
            clientSecret: this.clientSecret,
        });
        this.storeToken(token);
    }

    /** Explicitly refreshes the current token; `getAccessToken()` already does this automatically when needed. */
    async refreshToken(): Promise<void> {
        if (!this.token) {
            throw new Error("Not signed in yet; call exchangeCode() first.");
        }
        const refreshed = await this.client.refreshToken(this.token.refreshToken, this.clientId, {
            clientSecret: this.clientSecret,
        });
        this.storeToken(refreshed);
    }

    async getAccessToken(): Promise<string> {
        if (!this.token) {
            throw new Error("Not signed in yet; call exchangeCode() first.");
        }
        const expiresAt = this.token.obtainedAt + this.token.expiresInSeconds * 1000;
        if (expiresAt <= Date.now() + EXPIRY_SAFETY_MARGIN_MS) {
            await this.refreshToken();
        }
        return this.token!.accessToken;
    }

    private storeToken(token: ThreeLeggedToken): void {
        this.token = {
            accessToken: token.access_token,
            refreshToken: token.refresh_token,
            obtainedAt: Date.now(),
            expiresInSeconds: token.expires_in,
        };
    }
}
