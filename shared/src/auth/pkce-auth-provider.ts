import { createHash, randomBytes } from "node:crypto";
import { ThreeLeggedAuthProvider } from "./three-legged-auth-provider.js";

/**
 * PKCE: like `UserAuthProvider` (3LO), but for public clients that cannot safely
 * hold a client secret (single-page apps, desktop/mobile apps, CLIs).
 * In place of a secret, each login generates a fresh `code_verifier`/`code_challenge`
 * pair (RFC 7636, `S256` method) - the challenge is sent with the authorization request
 * and the verifier with the token exchange, proving both belong to the same login attempt.
 *
 * See {@link ThreeLeggedAuthProvider} for the sign-in/refresh lifecycle, and
 * https://aps.autodesk.com/en/docs/oauth/v2/tutorials/get-3-legged-token-pkce/get-3-legged-token-pkce/
 */
export class PkceAuthProvider extends ThreeLeggedAuthProvider {
    private codeVerifier: string | undefined;

    constructor(clientId: string, redirectUri: string) {
        super(clientId, redirectUri);
    }

    override async exchangeCode(code: string): Promise<void> {
        await super.exchangeCode(code);
        // The verifier is single-use; a later exchange needs a fresh generateAuthUrl().
        this.codeVerifier = undefined;
    }

    protected authorizeParams() {
        this.codeVerifier = randomBytes(32).toString("base64url");
        return {
            codeChallenge: createHash("sha256").update(this.codeVerifier).digest("base64url"),
            codeChallengeMethod: "S256",
        };
    }

    protected exchangeParams() {
        if (!this.codeVerifier) {
            throw new Error("No PKCE flow in progress; call generateAuthUrl() first.");
        }
        return { code_verifier: this.codeVerifier };
    }

    protected refreshParams() {
        // Public client: no secret to present.
        return {};
    }
}
