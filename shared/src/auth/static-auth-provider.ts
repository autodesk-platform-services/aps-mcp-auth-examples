import type { IAuthenticationProvider } from "@aps_sdk/autodesk-sdkmanager";

/**
 * Wraps an already-resolved access token string as an `IAuthenticationProvider`.
 * Useful whenever an APS access token was obtained some other way - e.g. exchanged
 * from an upstream token by a separate service, or pasted in for a quick script -
 * and just needs to be served back on `getAccessToken()`, with none of the sign-in,
 * caching, or refresh behavior the other providers implement.
 */
export class StaticAuthProvider implements IAuthenticationProvider {
    constructor(private readonly accessToken: string) {}

    async getAccessToken(): Promise<string> {
        return this.accessToken;
    }
}
