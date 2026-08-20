import { AppAuthProvider } from "./app-auth-provider.js";
import { PkceAuthProvider } from "./pkce-auth-provider.js";
import { ServiceAuthProvider } from "./service-auth-provider.js";
import { UserAuthProvider } from "./user-auth-provider.js";
import type { ApsAuthConfig } from "../config/aps-auth-config.js";

/**
 * Instantiates the auth provider implied by `config`. For 2LO/SSA the result is
 * ready to use immediately. For 3LO/PKCE the result still needs a user to sign in
 * (see `UserAuthProvider.generateAuthUrl`/`exchangeCode`, or the same methods on
 * `PkceAuthProvider`) before `getAccessToken()` will succeed - this factory only
 * constructs it, it does not drive the login flow.
 */
export function createApsAuthProvider(config: ApsAuthConfig): AppAuthProvider | UserAuthProvider | PkceAuthProvider | ServiceAuthProvider {
    switch (config.mode) {
        case "2lo":
            return new AppAuthProvider(config.clientId, config.clientSecret!);
        case "3lo":
            return new UserAuthProvider(config.clientId, config.clientSecret!, config.callbackUrl!);
        case "pkce":
            return new PkceAuthProvider(config.clientId, config.callbackUrl!);
        case "ssa":
            return new ServiceAuthProvider(config.clientId, config.serviceAccountId!, config.keyId!, config.privateKey!);
    }
}
