import { randomUUID } from "node:crypto";
import { createServer } from "node:http";
import type { ThreeLeggedAuthProvider } from "@aps-mcp-auth-examples/shared";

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
 * Host and port to listen on, from the provider's redirect URI. Rejects anything that
 * isn't loopback: this listener is unauthenticated, so it must never leave the machine.
 */
function loopbackTarget(redirectUri: string): { host: string; port: number } {
    const url = new URL(redirectUri);
    // URL.hostname wraps IPv6 literals in brackets; Node's listen() wants them bare.
    const hostname = url.hostname.replace(/^\[|\]$/g, "");
    if (hostname !== "localhost" && hostname !== "127.0.0.1" && hostname !== "::1") {
        throw new Error(`APS_CALLBACK_URL must be a loopback URL (localhost, 127.0.0.1 or [::1]). Got: ${redirectUri}`);
    }
    // Binding the name "localhost" follows the resolver to just one of ::1 / 127.0.0.1.
    // Pin it to the IPv4 address RFC 8252 recommends; browsers try both families anyway.
    const host = hostname === "localhost" ? "127.0.0.1" : hostname;
    return { host, port: url.port ? Number(url.port) : url.protocol === "https:" ? 443 : 80 };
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
export function beginInteractiveSignIn(provider: ThreeLeggedAuthProvider, scopes?: string[]): Promise<PendingSignIn> {
    let resolveReady!: () => void;
    let rejectReady!: (error: unknown) => void;
    const ready = new Promise<void>((resolve, reject) => {
        resolveReady = resolve;
        rejectReady = reject;
    });

    return new Promise((resolveStart, rejectStart) => {
        const { host, port } = loopbackTarget(provider.redirectUri);
        const { pathname } = new URL(provider.redirectUri);

        // Ties the redirect we accept back to the authorization request we started,
        // so a stray or forged callback can't complete somebody else's sign-in.
        const expectedState = randomUUID();

        const timeout = setTimeout(() => {
            server.close();
            rejectReady(new Error(`Sign-in was not completed within ${SIGN_IN_TIMEOUT_MS / 60_000} minutes.`));
        }, SIGN_IN_TIMEOUT_MS);
        // Waiting for a sign-in nobody is going to complete shouldn't keep the process alive.
        timeout.unref();

        /** Releases the port and settles `ready` exactly once. */
        const finish = (settle: () => void) => {
            clearTimeout(timeout);
            server.close();
            settle();
        };

        const server = createServer((req, res) => {
            const requestUrl = new URL(req.url ?? "/", provider.redirectUri);
            if (requestUrl.pathname !== pathname) {
                res.writeHead(404).end();
                return;
            }

            // Not our redirect. Answer it but keep listening; the real user may still be mid-flow.
            if (requestUrl.searchParams.get("state") !== expectedState) {
                res.writeHead(400, { "content-type": "text/html" }).end("<h1>Unexpected sign-in callback</h1>");
                return;
            }

            // User denied consent or APS reported some other failure.
            const error = requestUrl.searchParams.get("error");
            if (error) {
                res.writeHead(400, { "content-type": "text/html" }).end(`<h1>Sign-in failed</h1><p>${error}</p>`);
                finish(() => rejectReady(new Error(`APS sign-in failed: ${error}`)));
                return;
            }

            const code = requestUrl.searchParams.get("code");
            if (!code) {
                res.writeHead(400, { "content-type": "text/html" }).end("<h1>Missing authorization code</h1>");
                return;
            }

            res.writeHead(200, { "content-type": "text/html" }).end(
                "<h1>Signed in.</h1><p>You can close this tab and return to your assistant.</p>",
            );
            finish(() => provider.exchangeCode(code).then(resolveReady, rejectReady));
        });

        server.on("error", (error) => {
            clearTimeout(timeout);
            rejectStart(error);
        });

        // Only once the callback server is actually listening do we hand back the URL to visit.
        server.listen(port, host, () => {
            resolveStart({ authUrl: provider.generateAuthUrl(scopes, expectedState), ready });
        });
    });
}
