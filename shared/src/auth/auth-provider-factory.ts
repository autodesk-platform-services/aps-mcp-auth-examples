import { AppAuthProvider } from "./app-auth-provider.js";
import { PkceAuthProvider } from "./pkce-auth-provider.js";
import { ServiceAuthProvider } from "./service-auth-provider.js";
import { ThreeLeggedAuthProvider } from "./three-legged-auth-provider.js";
import { UserAuthProvider } from "./user-auth-provider.js";
import type { ApsAuthConfig } from "../config/aps-auth-config.js";

/**
 * Instantiates the auth provider implied by `config`. 2LO/SSA are ready immediately;
 * 3LO/PKCE return a {@link ThreeLeggedAuthProvider} that still needs a user to sign in.
 * Test the result with `instanceof ThreeLeggedAuthProvider` rather than re-inspecting
 * `config.mode`, so 3LO and PKCE stay on one path and no cast is needed.
 */
export function createApsAuthProvider(config: ApsAuthConfig): AppAuthProvider | ThreeLeggedAuthProvider | ServiceAuthProvider {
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
