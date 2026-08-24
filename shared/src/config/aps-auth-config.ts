const APS_AUTH_MODES = ["2lo", "3lo", "pkce", "ssa"] as const;
export type ApsAuthMode = (typeof APS_AUTH_MODES)[number];

/**
 * `true` for the modes where the APS identity belongs to an individual signed-in Autodesk
 * user - and therefore has to be established per caller, interactively.
 */
export function isDelegatedMode(mode: ApsAuthMode): boolean {
    return mode === "3lo" || mode === "pkce";
}

/**
 * Reads and validates the `APS_AUTH_MODE` switch on its own, for servers that need to
 * know the mode before deciding which other variables are relevant.
 */
export function readApsAuthMode(env: NodeJS.ProcessEnv = process.env): ApsAuthMode {
    const mode = env.APS_AUTH_MODE ?? "2lo";
    if (!APS_AUTH_MODES.includes(mode as ApsAuthMode)) {
        throw new Error(`Unknown APS_AUTH_MODE "${mode}"; expected one of: ${APS_AUTH_MODES.join(", ")}.`);
    }
    return mode as ApsAuthMode;
}
