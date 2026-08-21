// Environment-variable readers. They throw rather than exiting: killing the process is
// the caller's decision. Each server turns a throw into a one-line message and exit(1).

/** Reads `name` from `env`, falling back to `fallback` if provided, throwing if neither is set. */
export function requireEnv(env: NodeJS.ProcessEnv, name: string, fallback?: string): string {
    const value = env[name] || fallback;
    if (!value) {
        throw new Error(`Missing required environment variable: ${name}`);
    }
    return value;
}

/** Like {@link requireEnv}, but parses the value as a URL with an explicit http(s) scheme. */
export function requireUrl(env: NodeJS.ProcessEnv, name: string, fallback?: string): URL {
    const value = requireEnv(env, name, fallback);
    let url: URL;
    try {
        url = new URL(value);
    } catch {
        throw new Error(
            `${name} must be a full URL including scheme, e.g. https://your-server.example.com or http://localhost:8081. Got: ${value}`,
        );
    }
    if (url.protocol !== "http:" && url.protocol !== "https:") {
        throw new Error(`${name} must use http:// or https://. Got: ${value}`);
    }
    return url;
}

/** Like {@link requireEnv}, but parses the value as a finite number. */
export function requireNumber(env: NodeJS.ProcessEnv, name: string, fallback?: number): number {
    const raw = env[name];
    if (!raw) {
        if (fallback === undefined) {
            throw new Error(`Missing required environment variable: ${name}`);
        }
        return fallback;
    }
    const value = Number(raw);
    if (!Number.isFinite(value)) {
        throw new Error(`${name} must be a number. Got: ${raw}`);
    }
    return value;
}
