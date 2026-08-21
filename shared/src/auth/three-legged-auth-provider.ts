import { AuthenticationClient, ResponseType, Scopes, type ThreeLeggedToken } from "@aps_sdk/authentication";
import type { IAuthenticationProvider } from "@aps_sdk/autodesk-sdkmanager";

export const DEFAULT_SCOPES: Scopes[] = [Scopes.DataRead];

// Refresh a bit before actual expiry to avoid handing out a token that expires mid-request.
export const EXPIRY_SAFETY_MARGIN_MS = 60_000;

/**
 * Thrown when a provider has no usable APS session - either nobody has signed in yet,
 * or the refresh token was rejected outright and a new sign-in is required.
 *
 * Callers should treat *only* this error as "send the user through sign-in again".
 * Anything else out of `getAccessToken()` is a genuine failure (network blip, APS
 * outage) and should surface as an error rather than a misleading sign-in prompt.
 */
export class NotSignedInError extends Error {
    constructor(message = "Not signed in to APS yet; complete the sign-in flow first.", options?: ErrorOptions) {
        super(message, options);
        this.name = "NotSignedInError";
    }
}

interface StoredToken {
    accessToken: string;
    refreshToken: string;
    obtainedAt: number;
    expiresInSeconds: number;
}

/**
 * Best-effort test for "this grant is dead" (refresh token expired or revoked) rather
 * than "the refresh request failed". APS answers the former with HTTP 400 plus an
 * `invalid_grant` code; anything else is treated as transient, so a temporary outage
 * never silently discards a good session.
 */
function isInvalidGrant(error: unknown): boolean {
    const response = (error as { axiosError?: { response?: { status?: number; data?: { error?: string } } } })?.axiosError?.response;
    return response?.status === 400 && response?.data?.error === "invalid_grant";
}

/**
 * Shared machinery for the two 3-legged (per-user) flows: building the authorization
 * URL, exchanging the callback code, storing the resulting token pair, and refreshing
 * it just before expiry. Subclasses supply only the credentials that distinguish the
 * flow - a client secret for a confidential client, a PKCE verifier for a public one.
 *
 * Both start out unauthenticated: callers must drive the user through
 * `generateAuthUrl()` -> browser consent -> `exchangeCode()` once before
 * `getAccessToken()` will succeed. After that, refresh happens automatically.
 */
export abstract class ThreeLeggedAuthProvider implements IAuthenticationProvider {
    protected readonly client = new AuthenticationClient();
    private token: StoredToken | undefined;
    private refreshInFlight: Promise<void> | undefined;

    protected constructor(
        protected readonly clientId: string,
        /** Public so callers (e.g. a loopback callback listener) can't disagree with the provider about it. */
        readonly redirectUri: string,
    ) {}

    get isSignedIn(): boolean {
        return this.token !== undefined;
    }

    /**
     * Extra `authorize()` parameters. Called once per `generateAuthUrl()`, so a subclass
     * can also record per-login state. Async because `PkceAuthProvider` generates its
     * challenge via the `pkce-challenge` package, which hashes with Web Crypto.
     */
    protected abstract authorizeParams(): Promise<{ codeChallenge?: string; codeChallengeMethod?: string }>;

    /** Credentials proving this client may redeem an authorization code. */
    protected abstract exchangeParams(): { clientSecret?: string; code_verifier?: string };

    /** Credentials proving this client may redeem a refresh token. */
    protected abstract refreshParams(): { clientSecret?: string };

    /** Builds the URL the end user must visit to sign in and grant consent. */
    async generateAuthUrl(scopes: string[] = DEFAULT_SCOPES, state?: string): Promise<string> {
        return this.client.authorize(this.clientId, ResponseType.Code, this.redirectUri, scopes as Scopes[], {
            state,
            ...(await this.authorizeParams()),
        });
    }

    /** Exchanges the authorization code received on the redirect callback for tokens. */
    async exchangeCode(code: string): Promise<void> {
        this.storeToken(await this.client.getThreeLeggedToken(this.clientId, code, this.redirectUri, this.exchangeParams()));
    }

    /** Explicitly refreshes the current token; `getAccessToken()` already does this automatically when needed. */
    async refreshToken(): Promise<void> {
        if (!this.token) {
            throw new NotSignedInError();
        }
        // APS rotates refresh tokens, so two concurrent refreshes would race to invalidate
        // each other's. Share one in-flight attempt instead.
        this.refreshInFlight ??= this.doRefresh(this.token.refreshToken).finally(() => (this.refreshInFlight = undefined));
        return this.refreshInFlight;
    }

    async getAccessToken(): Promise<string> {
        if (!this.token) {
            throw new NotSignedInError();
        }
        const expiresAt = this.token.obtainedAt + this.token.expiresInSeconds * 1000;
        if (expiresAt <= Date.now() + EXPIRY_SAFETY_MARGIN_MS) {
            await this.refreshToken();
        }
        // refreshToken() either replaced the token or threw, so this is set.
        return this.token!.accessToken;
    }

    private async doRefresh(refreshToken: string): Promise<void> {
        try {
            this.storeToken(await this.client.refreshToken(refreshToken, this.clientId, this.refreshParams()));
        } catch (error) {
            if (!isInvalidGrant(error)) {
                throw error;
            }
            this.token = undefined;
            throw new NotSignedInError("The APS refresh token is no longer valid; sign in again.", { cause: error });
        }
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
