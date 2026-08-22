// The four APS auth providers. Most code should build one via createApsAuthProvider()
// and branch on `instanceof ThreeLeggedAuthProvider` instead of naming these directly.
export { AppAuthProvider } from "./auth/app-auth-provider.js";
export { ServiceAuthProvider } from "./auth/service-auth-provider.js";
export { StaticAuthProvider } from "./auth/static-auth-provider.js";
export { NotSignedInError, ThreeLeggedAuthProvider } from "./auth/three-legged-auth-provider.js";
export { createApsAuthProvider } from "./auth/auth-provider-factory.js";
export { startCallbackListener } from "./auth/callback-server.js";

export {
    type ApsAuthMode,
    type ApsAuthConfig,
    isDelegatedMode,
    readApsAuthMode,
    readApsAuthConfigFromEnv,
} from "./config/aps-auth-config.js";
export { requireEnv, requireUrl, requireNumber } from "./config/env.js";

export { fetchOAuthMetadata } from "./util/fetch-oauth-metadata.js";

export { registerApsTools, type WithApsAuth } from "./tools/register.js";
