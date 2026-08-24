import { createPrivateKey, randomUUID } from "node:crypto";
import { SignJWT } from "jose";
import type { IAuthenticationProvider } from "@aps_sdk/autodesk-sdkmanager";
import { DEFAULT_SCOPES, EXPIRY_SAFETY_MARGIN_MS } from "./constants.js";

const TOKEN_ENDPOINT = "https://developer.api.autodesk.com/authentication/v2/token";
const JWT_BEARER_GRANT_TYPE = "urn:ietf:params:oauth:grant-type:jwt-bearer";

/**
 * Secure Service Account (SSA): a non-human APS identity with no interactive login - a JWT assertion
 * signed with its private key is exchanged for a token. See https://aps.autodesk.com/en/docs/ssa/v1/developers_guide/overview/
 */
export class ServiceAuthProvider implements IAuthenticationProvider {
    private cached: { accessToken: string; expiresAt: number } | undefined;

    constructor(
        private readonly clientId: string,
        private readonly serviceAccountId: string,
        private readonly keyId: string,
        private readonly privateKeyPem: string,
    ) {}

    async getAccessToken(scopes: string[] = DEFAULT_SCOPES): Promise<string> {
        // Same caching caveats as AppAuthProvider: one token, no per-scope keying.
        if (!this.cached || this.cached.expiresAt <= Date.now()) {
            const token = await this.requestToken(scopes);
            this.cached = {
                accessToken: token.access_token,
                expiresAt: Date.now() + token.expires_in * 1000 - EXPIRY_SAFETY_MARGIN_MS,
            };
        }
        return this.cached.accessToken;
    }

    private async requestToken(scopes: string[]): Promise<{ access_token: string; expires_in: number }> {
        const response = await fetch(TOKEN_ENDPOINT, {
            method: "POST",
            headers: { "content-type": "application/x-www-form-urlencoded" },
            body: new URLSearchParams({
                grant_type: JWT_BEARER_GRANT_TYPE,
                assertion: await this.createAssertion(scopes),
                scope: scopes.join(" "),
            }),
        });
        if (!response.ok) {
            throw new Error(`SSA token exchange failed with HTTP ${response.status}: ${await response.text()}`);
        }
        return response.json() as Promise<{ access_token: string; expires_in: number }>;
    }

    /** The signed JWT that stands in for a client secret: proof we hold the service account's private key. */
    private async createAssertion(scopes: string[]): Promise<string> {
        // node:crypto detects PKCS#1 ("RSA PRIVATE KEY") vs PKCS#8 ("PRIVATE KEY") from the PEM header,
        // so this accepts both - unlike jose's importPKCS8, which only accepts PKCS#8. APS issues SSA
        // keys in PKCS#1 form, so this needs to handle that.
        const privateKey = createPrivateKey(this.privateKeyPem);
        return new SignJWT({ scope: scopes.join(" ") })
            .setProtectedHeader({ alg: "RS256", kid: this.keyId })
            .setIssuer(this.clientId)
            .setSubject(this.serviceAccountId)
            .setAudience(TOKEN_ENDPOINT)
            .setJti(randomUUID())
            .setIssuedAt()
            .setExpirationTime("5m")
            .sign(privateKey);
    }
}
