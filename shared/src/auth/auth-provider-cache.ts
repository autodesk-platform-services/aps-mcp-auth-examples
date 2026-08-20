import type { IAuthenticationProvider } from "@aps_sdk/autodesk-sdkmanager";

/**
 * Lazily creates and memoizes one `IAuthenticationProvider` per key.
 *
 * For 2LO/SSA, every key should resolve to the same shared instance (there is no
 * per-user APS identity for those modes) - pass a `factory` that ignores its
 * argument and always returns the same provider. For 3LO, pass a `factory` that
 * builds a fresh `UserAuthProvider` per key (e.g. per IdP subject or per proxy
 * user), so each end user's APS sign-in state is kept separate.
 */
export class AuthProviderCache<K = string> {
    private readonly providers = new Map<K, IAuthenticationProvider>();

    constructor(private readonly factory: (key: K) => IAuthenticationProvider) {}

    get(key: K): IAuthenticationProvider {
        let provider = this.providers.get(key);
        if (!provider) {
            provider = this.factory(key);
            this.providers.set(key, provider);
        }
        return provider;
    }

    has(key: K): boolean {
        return this.providers.has(key);
    }
}
