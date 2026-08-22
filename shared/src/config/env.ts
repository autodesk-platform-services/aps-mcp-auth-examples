// Environment-variable readers. They throw rather than exiting: killing the process is
// the caller's decision. Each server turns a throw into a one-line message and exit(1).

/** Reads `name` from `env`, throwing if it is unset or empty. */
export function requireEnv(env: NodeJS.ProcessEnv, name: string): string {
    const value = env[name];
    if (!value) {
        throw new Error(`Missing required environment variable: ${name}`);
    }
    return value;
}

/** Like {@link requireEnv}, but parses the value as a URL with an explicit http(s) scheme. */
export function requireUrl(env: NodeJS.ProcessEnv, name: string): URL {
    const value = requireEnv(env, name);
    const url = URL.parse(value);
    if (!url || (url.protocol !== "http:" && url.protocol !== "https:")) {
        throw new Error(
            `${name} must be a full http(s) URL, e.g. https://your-server.example.com or http://localhost:8081. Got: ${value}`,
        );
    }
    return url;
}

/** Like {@link requireEnv}, but parses the value as a number, falling back to `fallback` if unset. */
export function requireNumber(env: NodeJS.ProcessEnv, name: string, fallback: number): number {
    const raw = env[name];
    if (!raw) {
        return fallback;
    }
    const value = Number(raw);
    if (!Number.isFinite(value)) {
        throw new Error(`${name} must be a number. Got: ${raw}`);
    }
    return value;
}
