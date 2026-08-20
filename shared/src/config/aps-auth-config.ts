export type ApsAuthMode = "2lo" | "3lo" | "pkce" | "ssa";

export interface ApsAuthConfig {
    mode: ApsAuthMode;
    clientId: string;
    // 2LO, 3LO
    clientSecret?: string;
    // 3LO, PKCE
    callbackUrl?: string;
    // SSA only
    serviceAccountId?: string;
    keyId?: string;
    privateKey?: string;
}

export function required(env: NodeJS.ProcessEnv, name: string): string {
    const value = env[name];
    if (!value) {
        throw new Error(`Missing required environment variable: ${name}`);
    }
    return value;
}

/**
 * Parses `value` as a URL, requiring an explicit http:// or https:// scheme. Fails
 * fast (logs and exits) so a malformed URL is caught at startup rather than
 * surfacing as a cryptic error deep inside request handling.
 */
export function validateUrl(value: string, name: string): URL {
    let url: URL;
    try {
        url = new URL(value);
    } catch {
        console.error(`${name} must be a full URL including scheme, e.g. https://your-server.example.com or http://localhost:8081. Got: ${value}`);
        process.exit(1);
    }
    if (url.protocol !== "http:" && url.protocol !== "https:") {
        console.error(`${name} must use http:// or https://. Got: ${value}`);
        process.exit(1);
    }
    return url;
}

/** Like {@link required}, but also validates the value is a well-formed http(s) URL. */
export function requireUrl(env: NodeJS.ProcessEnv, name: string): URL {
    return validateUrl(required(env, name), name);
}

/**
 * Parses `value` as a finite number. Fails fast (logs and exits) so a malformed
 * value (e.g. resulting in `NaN`) is caught at startup rather than surfacing as a
 * cryptic error deep inside request handling.
 */
export function validateNumber(value: string, name: string): number {
    const num = Number(value);
    if (!Number.isFinite(num)) {
        console.error(`${name} must be a number. Got: ${value}`);
        process.exit(1);
    }
    return num;
}

/** Like {@link required}, but also validates the value is a well-formed number. */
export function requireNumber(env: NodeJS.ProcessEnv, name: string): number {
    return validateNumber(required(env, name), name);
}

/**
 * Reads the `APS_AUTH_MODE` switch plus whichever mode-specific environment
 * variables it implies. Fails fast (throws) if anything required is missing, so
 * misconfiguration is caught at startup rather than on the first tool call.
 */
export function readApsAuthConfigFromEnv(env: NodeJS.ProcessEnv = process.env): ApsAuthConfig {
    const mode = (env.APS_AUTH_MODE ?? "2lo") as ApsAuthMode;
    const clientId = required(env, "APS_CLIENT_ID");

    switch (mode) {
        case "2lo":
            return { mode, clientId, clientSecret: required(env, "APS_CLIENT_SECRET") };
        case "3lo":
            return {
                mode,
                clientId,
                clientSecret: required(env, "APS_CLIENT_SECRET"),
                callbackUrl: requireUrl(env, "APS_CALLBACK_URL").toString(),
            };
        case "pkce":
            // No client secret: PKCE is for public clients that cannot hold one safely.
            return { mode, clientId, callbackUrl: requireUrl(env, "APS_CALLBACK_URL").toString() };
        case "ssa":
            return {
                mode,
                clientId,
                serviceAccountId: required(env, "APS_SA_ID"),
                keyId: required(env, "APS_SA_KEY_ID"),
                privateKey: required(env, "APS_SA_PRIVATE_KEY").replace(/\\n/g, "\n"),
            };
        default:
            throw new Error(`Unknown APS_AUTH_MODE "${mode}"; expected one of: 2lo, 3lo, pkce, ssa.`);
    }
}
