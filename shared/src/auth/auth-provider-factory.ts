import { AppAuthProvider } from "./app-auth-provider.js";
import { ServiceAuthProvider } from "./service-auth-provider.js";
import { ThreeLeggedAuthProvider } from "./three-legged-auth-provider.js";
import type { ApsAuthConfig } from "../config/aps-auth-config.js";

/**
 * Instantiates the auth provider implied by `config`. 2LO/SSA are ready immediately;
 * 3LO/PKCE return a {@link ThreeLeggedAuthProvider} that still needs a user to sign in.
 * Test the result with `instanceof ThreeLeggedAuthProvider` rather than re-inspecting
 * `config.mode`, so 3LO and PKCE stay on one path.
 */
export function createApsAuthProvider(config: ApsAuthConfig): AppAuthProvider | ThreeLeggedAuthProvider | ServiceAuthProvider {
    switch (config.mode) {
        case "2lo":
            return new AppAuthProvider(config.clientId, config.clientSecret);
        case "3lo":
            return new ThreeLeggedAuthProvider(config.clientId, config.callbackUrl, config.clientSecret);
        case "pkce":
            // Same class, no secret: that alone is what makes it the public-client flow.
            return new ThreeLeggedAuthProvider(config.clientId, config.callbackUrl);
        case "ssa":
            return new ServiceAuthProvider(config.clientId, config.serviceAccountId, config.keyId, config.privateKey);
    }
}
