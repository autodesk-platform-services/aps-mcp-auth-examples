import { requireEnv, requireUrl } from "./env.js";

const APS_AUTH_MODES = ["2lo", "3lo", "pkce", "ssa"] as const;
export type ApsAuthMode = (typeof APS_AUTH_MODES)[number];

/**
 * The credentials each auth mode needs, as a discriminated union - so the type itself
 * documents which variables matter for which mode, and nothing downstream has to assert
 * that a field it needs is really there.
 */
export type ApsAuthConfig =
    | { mode: "2lo"; clientId: string; clientSecret: string }
    | { mode: "3lo"; clientId: string; clientSecret: string; callbackUrl: string }
    | { mode: "pkce"; clientId: string; callbackUrl: string }
    | { mode: "ssa"; clientId: string; serviceAccountId: string; keyId: string; privateKey: string };

/**
 * `true` for the modes where the APS identity belongs to an individual signed-in
 * Autodesk user (and therefore has to be established per caller, interactively)
 * rather than to the application itself.
 */
export function isDelegatedMode(mode: ApsAuthMode): boolean {
    return mode === "3lo" || mode === "pkce";
}

/**
 * Reads and validates the `APS_AUTH_MODE` switch on its own, for servers that need
 * to know the mode before deciding which other variables are relevant.
 */
export function readApsAuthMode(env: NodeJS.ProcessEnv = process.env): ApsAuthMode {
    const mode = env.APS_AUTH_MODE ?? "2lo";
    if (!APS_AUTH_MODES.includes(mode as ApsAuthMode)) {
        throw new Error(`Unknown APS_AUTH_MODE "${mode}"; expected one of: ${APS_AUTH_MODES.join(", ")}.`);
    }
    return mode as ApsAuthMode;
}

/**
 * Reads the `APS_AUTH_MODE` switch plus whichever mode-specific environment
 * variables it implies. Fails fast (throws) if anything required is missing, so
 * misconfiguration is caught at startup rather than on the first tool call.
 */
export function readApsAuthConfigFromEnv(env: NodeJS.ProcessEnv = process.env): ApsAuthConfig {
    const mode = readApsAuthMode(env);
    const clientId = requireEnv(env, "APS_CLIENT_ID");

    switch (mode) {
        case "2lo":
            return { mode, clientId, clientSecret: requireEnv(env, "APS_CLIENT_SECRET") };
        case "3lo":
            return {
                mode,
                clientId,
                clientSecret: requireEnv(env, "APS_CLIENT_SECRET"),
                callbackUrl: requireUrl(env, "APS_CALLBACK_URL").toString(),
            };
        case "pkce":
            // No client secret: PKCE is for public clients that cannot hold one safely.
            return { mode, clientId, callbackUrl: requireUrl(env, "APS_CALLBACK_URL").toString() };
        case "ssa":
            return {
                mode,
                clientId,
                serviceAccountId: requireEnv(env, "APS_SA_ID"),
                keyId: requireEnv(env, "APS_SA_KEY_ID"),
                privateKey: requireEnv(env, "APS_SA_PRIVATE_KEY").replace(/\\n/g, "\n"),
            };
    }
}
