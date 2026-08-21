import { randomUUID } from "node:crypto";
import { startCallbackServer, type ThreeLeggedAuthProvider } from "@aps-mcp-auth-examples/shared";

/** How long the callback listener waits for the user before giving up and releasing the port. */
const SIGN_IN_TIMEOUT_MS = 5 * 60_000;

/** Result of starting an interactive sign-in: the link to send the user to, plus its eventual outcome. */
export interface PendingSignIn {
    /** URL the user must open in a browser to sign in and grant consent. */
    authUrl: string;
    /** Resolves once the user has completed sign-in and the provider is ready to use; rejects if sign-in fails or times out. */
    ready: Promise<void>;
}

/**
 * Host, port and path to listen on, from the provider's redirect URI. Rejects anything
 * that isn't loopback: this listener is unauthenticated, so it must never leave the machine.
 */
function loopbackTarget(redirectUri: string): { host: string; port: number; path: string } {
    const url = new URL(redirectUri);
    // URL.hostname wraps IPv6 literals in brackets; Node's listen() wants them bare.
    const hostname = url.hostname.replace(/^\[|\]$/g, "");
    if (hostname !== "localhost" && hostname !== "127.0.0.1" && hostname !== "::1") {
        throw new Error(`APS_CALLBACK_URL must be a loopback URL (localhost, 127.0.0.1 or [::1]). Got: ${redirectUri}`);
    }
    // Binding the name "localhost" follows the resolver to just one of ::1 / 127.0.0.1.
    // Pin it to the IPv4 address RFC 8252 recommends; browsers try both families anyway.
    const host = hostname === "localhost" ? "127.0.0.1" : hostname;
    return { host, port: url.port ? Number(url.port) : url.protocol === "https:" ? 443 : 80, path: url.pathname };
}

/**
 * Starts a one-time, interactive 3LO/PKCE sign-in for local tools: binds a short-lived
 * HTTP server to the loopback callback URL, then resolves with the APS authorization
 * URL to send the user to.
 *
 * It resolves as soon as that server is listening rather than waiting for the user, so
 * a caller can hand `authUrl` straight back as a tool result and let `ready` settle in
 * the background. A later call can await `ready`, or just retry after the user signs in.
 *
 * The redirect URI comes from `provider`, so the address we listen on and the one APS
 * redirects to cannot drift apart. It must be registered on the APS app.
 */
export async function beginInteractiveSignIn(provider: ThreeLeggedAuthProvider, scopes?: string[]): Promise<PendingSignIn> {
    const { host, port, path } = loopbackTarget(provider.redirectUri);

    // Ties the redirect we accept back to the authorization request we started,
    // so a stray or forged callback can't complete somebody else's sign-in.
    const state = randomUUID();

    const callbackServer = await startCallbackServer({ host, port, path, state, timeoutMs: SIGN_IN_TIMEOUT_MS });

    let authUrl: string;
    try {
        // Sent to APS as-is - it must match `provider.redirectUri` exactly, not just
        // the host/port/path the listener above was resolved to.
        authUrl = await provider.generateAuthUrl(scopes, state);
    } catch (error) {
        callbackServer.close();
        throw error;
    }

    const ready = callbackServer.waitForCode().then((code) => provider.exchangeCode(code));

    return { authUrl, ready };
}
