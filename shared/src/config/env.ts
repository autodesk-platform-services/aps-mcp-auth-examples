import { z } from "zod";

// Environment-variable readers, validated with the same zod already used for tool
// input schemas elsewhere in this repo. They throw rather than exiting: killing the
// process is the caller's decision. Each server turns a throw into a one-line message
// and exit(1).

/** Reads `name` from `env`, falling back to `fallback` if provided, throwing if neither is set. */
export function requireEnv(env: NodeJS.ProcessEnv, name: string, fallback?: string): string {
    const value = env[name] || fallback;
    const result = z.string().nonempty().safeParse(value);
    if (!result.success) {
        throw new Error(`Missing required environment variable: ${name}`);
    }
    return result.data;
}

/** Like {@link requireEnv}, but parses the value as a URL with an explicit http(s) scheme. */
export function requireUrl(env: NodeJS.ProcessEnv, name: string, fallback?: string): URL {
    const value = requireEnv(env, name, fallback);
    // No `hostname` restriction: zod's built-in `httpUrl()` requires a dotted domain,
    // which would reject the loopback URLs (`localhost`, `127.0.0.1`) these examples use.
    const result = z.url({ protocol: /^https?$/ }).safeParse(value);
    if (!result.success) {
        throw new Error(
            `${name} must be a full URL including scheme, e.g. https://your-server.example.com or http://localhost:8081. Got: ${value}`,
        );
    }
    return new URL(result.data);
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
    const result = z.coerce.number().finite().safeParse(raw);
    if (!result.success) {
        throw new Error(`${name} must be a number. Got: ${raw}`);
    }
    return result.data;
}
