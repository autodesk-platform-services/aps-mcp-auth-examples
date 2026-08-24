import { AppAuthProvider } from "./app-auth-provider.js";
import { ServiceAuthProvider } from "./service-auth-provider.js";
import { ThreeLeggedAuthProvider } from "./three-legged-auth-provider.js";
import { readApsAuthMode } from "../config/aps-auth-config.js";
import { requireEnv, requireUrl } from "../config/env.js";

/**
 * Instantiates the auth provider implied by `APS_AUTH_MODE`, reading that mode's credentials
 * from `env` and throwing if any are missing, so misconfiguration surfaces at startup.
 * 2LO/SSA are ready immediately; 3LO/PKCE return a {@link ThreeLeggedAuthProvider} that still
 * needs a user to sign in - test for it with `instanceof` to keep 3LO and PKCE on one path.
 */
export function createApsAuthProvider(env: NodeJS.ProcessEnv = process.env): AppAuthProvider | ThreeLeggedAuthProvider | ServiceAuthProvider {
    const mode = readApsAuthMode(env);
    const clientId = requireEnv(env, "APS_CLIENT_ID");

    switch (mode) {
        case "2lo":
            return new AppAuthProvider(clientId, requireEnv(env, "APS_CLIENT_SECRET"));
        case "3lo":
            return new ThreeLeggedAuthProvider(clientId, requireUrl(env, "APS_CALLBACK_URL").toString(), requireEnv(env, "APS_CLIENT_SECRET"));
        case "pkce":
            // Same class, no secret: that alone is what makes it the public-client flow.
            return new ThreeLeggedAuthProvider(clientId, requireUrl(env, "APS_CALLBACK_URL").toString());
        case "ssa":
            return new ServiceAuthProvider(
                clientId,
                requireEnv(env, "APS_SA_ID"),
                requireEnv(env, "APS_SA_KEY_ID"),
                requireEnv(env, "APS_SA_PRIVATE_KEY").replace(/\\n/g, "\n"),
            );
    }
}
