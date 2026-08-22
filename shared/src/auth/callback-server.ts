import { createServer } from "node:http";

export interface CallbackListener {
    /** Resolves with the authorization code; rejects on an error response, state mismatch, or timeout. */
    code: Promise<string>;
    /** Idempotent. Called automatically once `code` settles. */
    close(): void;
}

/**
 * Binds an HTTP server to a loopback address and waits there for the OAuth redirect.
 * Resolves as soon as it is listening - not when the user finishes - so the caller can
 * hand out the authorization URL and let `code` settle in the background.
 */
export async function startCallbackListener(opts: {
    host: string;
    port: number;
    path: string;
    /** The callback's `state` must match this, or the flow is rejected as possible CSRF. */
    state: string;
    timeoutMs: number;
}): Promise<CallbackListener> {
    let resolve!: (code: string) => void;
    let reject!: (err: Error) => void;
    const code = new Promise<string>((res, rej) => {
        resolve = res;
        reject = rej;
    });

    const server = createServer((req, res) => {
        const url = new URL(req.url ?? "/", `http://${opts.host}`);
        // Ignore anything that isn't the callback, so e.g. a favicon request
        // doesn't get mistaken for a redirect that arrived without a code.
        if (url.pathname !== opts.path) {
            res.writeHead(404).end();
            return;
        }

        // `Connection: close` so this response leaves no keep-alive socket holding the
        // port, and settle only once it has flushed - close() runs the moment the promise
        // settles, and would otherwise truncate the page meant for the user.
        const reply = (status: number, message: string, settle: () => void) => {
            res.writeHead(status, { "content-type": "text/html; charset=utf-8", connection: "close" });
            res.end(`<!doctype html><meta charset="utf-8"><title>OAuth</title><p style="font:16px system-ui;padding:2rem">${message}</p>`, settle);
        };

        const params = url.searchParams;
        const error = params.get("error");
        const authorizationCode = params.get("code");

        if (error) {
            const description = params.get("error_description") ?? "no description";
            reply(400, "Authorization failed. You can close this tab.", () => reject(new Error(`${error}: ${description}`)));
        } else if (params.get("state") !== opts.state) {
            reply(400, "State mismatch. You can close this tab.", () => reject(new Error("State mismatch — possible CSRF")));
        } else if (!authorizationCode) {
            reply(400, "No authorization code received.", () => reject(new Error("Callback did not include a code")));
        } else {
            reply(200, "Authorization complete. You can close this tab.", () => resolve(authorizationCode));
        }
    });

    await new Promise<void>((res, rej) => {
        server.once("error", rej);
        server.listen(opts.port, opts.host, res);
    });

    const timer = setTimeout(() => reject(new Error(`Timed out waiting for OAuth callback after ${opts.timeoutMs} ms`)), opts.timeoutMs);
    timer.unref();

    const close = () => {
        clearTimeout(timer);
        // Graceful, so a reply still in flight isn't cut off; closeIdleConnections()
        // then releases the port instead of waiting on unused browser connections.
        server.close();
        server.closeIdleConnections();
    };

    // Tear down on both success and failure, without creating an unhandled rejection.
    code.then(close, close);

    return { code, close };
}
