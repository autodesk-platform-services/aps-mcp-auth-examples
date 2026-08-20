import { createHash, randomBytes } from "node:crypto";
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

/** Generates a PKCE (RFC 7636) `code_verifier`/`code_challenge` pair using the `S256` method. */
function generatePkcePair(): { codeVerifier: string; codeChallenge: string } {
    const codeVerifier = randomBytes(32).toString("base64url");
    const codeChallenge = createHash("sha256").update(codeVerifier).digest("base64url");
    return { codeVerifier, codeChallenge };
}

/**
 * PKCE: like `UserAuthProvider` (3LO), but for public clients that cannot safely
 * hold a client secret (single-page apps, desktop/mobile apps, CLIs).
 * In place of a secret, each login generates a fresh `code_verifier`/`code_challenge`
 * pair - the challenge is sent with the authorization request and the verifier with
 * the token exchange, proving both belong to the same login attempt.
 *
 * As with `UserAuthProvider`, callers must drive the user through `generateAuthUrl()`
 * -> browser consent -> `exchangeCode()` once before `getAccessToken()` will succeed.
 * After that, the access token is refreshed automatically as needed.
 *
 * See https://aps.autodesk.com/en/docs/oauth/v2/tutorials/get-3-legged-token-pkce/get-3-legged-token-pkce/
 */
export class PkceAuthProvider implements IAuthenticationProvider {
    private readonly client = new AuthenticationClient();
    private codeVerifier: string | undefined;
    private token: StoredToken | undefined;

    constructor(
        private readonly clientId: string,
        private readonly redirectUri: string,
    ) {}

    /**
     * Builds the URL the end user must visit to sign in and grant consent. Generates
     * a new code_verifier/code_challenge pair every call and holds the verifier in
     * memory until the matching `exchangeCode()` call completes the flow.
     */
    generateAuthUrl(scopes: string[] = DEFAULT_SCOPES, state?: string): string {
        const { codeVerifier, codeChallenge } = generatePkcePair();
        this.codeVerifier = codeVerifier;
        return this.client.authorize(this.clientId, ResponseType.Code, this.redirectUri, scopes as Scopes[], {
            state,
            codeChallenge,
            codeChallengeMethod: "S256",
        });
    }

    /** Exchanges the authorization code received on the redirect callback for tokens. */
    async exchangeCode(code: string): Promise<void> {
        if (!this.codeVerifier) {
            throw new Error("No PKCE flow in progress; call generateAuthUrl() first.");
        }
        const token = await this.client.getThreeLeggedToken(this.clientId, code, this.redirectUri, { code_verifier: this.codeVerifier });
        this.codeVerifier = undefined;
        this.storeToken(token);
    }

    /** Explicitly refreshes the current token; `getAccessToken()` already does this automatically when needed. */
    async refreshToken(): Promise<void> {
        if (!this.token) {
            throw new Error("Not signed in yet; call exchangeCode() first.");
        }
        const refreshed = await this.client.refreshToken(this.token.refreshToken, this.clientId);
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
