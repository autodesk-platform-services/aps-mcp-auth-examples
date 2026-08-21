import { ThreeLeggedAuthProvider } from "./three-legged-auth-provider.js";

/**
 * 3LO: an APS identity tied to one signed-in Autodesk user, for confidential clients
 * that can safely hold a client secret (i.e. anything server-side). The secret is what
 * proves this client may redeem the authorization and refresh tokens.
 *
 * See {@link ThreeLeggedAuthProvider} for the sign-in/refresh lifecycle, and
 * `PkceAuthProvider` for the public-client variant.
 */
export class UserAuthProvider extends ThreeLeggedAuthProvider {
    constructor(
        clientId: string,
        private readonly clientSecret: string,
        redirectUri: string,
    ) {
        super(clientId, redirectUri);
    }

    protected async authorizeParams() {
        return {};
    }

    protected exchangeParams() {
        return { clientSecret: this.clientSecret };
    }

    protected refreshParams() {
        return { clientSecret: this.clientSecret };
    }
}
