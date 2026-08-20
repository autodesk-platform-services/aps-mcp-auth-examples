import { createServer } from "node:http";

/** Shape shared by `UserAuthProvider` (3LO) and `PkceAuthProvider` (PKCE). */
export interface ThreeLeggedAuthProvider {
    generateAuthUrl(scopes?: string[], state?: string): string;
    exchangeCode(code: string): Promise<void>;
}

/** Result of starting an interactive sign-in: the link to send the user to, plus its eventual outcome. */
export interface PendingSignIn {
    /** URL the user must open in a browser to sign in and grant consent. */
    authUrl: string;
    /** Resolves once the user has completed sign-in and `provider` is ready to use; rejects if sign-in fails. */
    ready: Promise<void>;
}

/**
 * Starts a one-time, interactive 3LO/PKCE sign-in for command-line / local tools:
 * starts a short-lived HTTP server on the loopback callback URL to catch the
 * redirect, then resolves with the APS authorization URL to send the user to.
 *
 * Unlike a blocking sign-in, this doesn't wait for the user to actually finish -
 * it resolves as soon as the callback server is listening, so a caller can hand
 * `authUrl` straight back as a tool result (shown directly to the user, unlike
 * a `console.error` at startup, which is easy to miss) and let `ready` settle in
 * the background. A later tool call can await `ready`, or simply retry once the
 * user has completed sign-in.
 *
 * `callbackUrl` must match the provider's own redirect URI (and therefore the
 * callback URL registered with the APS app) and must be a `localhost`/`127.0.0.1`
 * URL, since this only listens on loopback.
 */
export function beginInteractiveSignIn(
    provider: ThreeLeggedAuthProvider,
    callbackUrl: string,
    scopes?: string[],
): Promise<PendingSignIn> {
    let resolveReady!: () => void;
    let rejectReady!: (error: unknown) => void;
    const ready = new Promise<void>((resolve, reject) => {
        resolveReady = resolve;
        rejectReady = reject;
    });

    return new Promise((resolveStart, rejectStart) => {
        const { port, pathname } = new URL(callbackUrl);
        const server = createServer((req, res) => {
            const requestUrl = new URL(req.url ?? "/", callbackUrl);
            if (requestUrl.pathname !== pathname) {
                res.writeHead(404).end();
                return;
            }

            // User denied consent or APS reported some other failure.
            const error = requestUrl.searchParams.get("error");
            if (error) {
                res.writeHead(400, { "content-type": "text/html" }).end(`<h1>Sign-in failed</h1><p>${error}</p>`);
                server.close();
                rejectReady(new Error(`APS sign-in failed: ${error}`));
                return;
            }

            // Callback hit without a code - not the redirect we're expecting, ignore it.
            const code = requestUrl.searchParams.get("code");
            if (!code) {
                res.writeHead(400, { "content-type": "text/html" }).end("<h1>Missing authorization code</h1>");
                return;
            }

            res.writeHead(200, { "content-type": "text/html" }).end(
                "<h1>Signed in.</h1><p>You can close this tab and return to your assistant.</p>",
            );
            server.close();
            provider.exchangeCode(code).then(resolveReady, rejectReady);
        });

        server.on("error", rejectStart);
        // Only once the callback server is actually listening do we hand back the URL to visit.
        server.listen(Number(port) || 80, () => {
            resolveStart({ authUrl: provider.generateAuthUrl(scopes), ready });
        });
    });
}
