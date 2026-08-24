import type { IAuthenticationProvider } from "@aps_sdk/autodesk-sdkmanager";

/**
 * Wraps an already-resolved access token as an `IAuthenticationProvider`, for tokens obtained
 * some other way - no sign-in, caching, or refresh behavior like in the other providers.
 */
export class StaticAuthProvider implements IAuthenticationProvider {
    constructor(private readonly accessToken: string) {}

    async getAccessToken(): Promise<string> {
        return this.accessToken;
    }
}
