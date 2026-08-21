import { createServer, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";

export interface CallbackServerOptions {
    /** Loopback host. Use "127.0.0.1" over "localhost" to avoid IPv6/IPv4 surprises. */
    host?: string;
    /** 0 = ephemeral port. Pin a fixed port if your AS does exact redirect_uri matching. */
    port?: number;
    path?: string;
    /** If provided, the callback's `state` must match, or the flow is rejected. */
    state?: string;
    timeoutMs?: number;
}

export interface CallbackServer {
    /** Pass this as `redirect_uri` in the authorization request. */
    redirectUri: string;
    /** Resolves with the authorization code; rejects on error, state mismatch, or timeout. */
    waitForCode(): Promise<string>;
    /** Idempotent. Called automatically once waitForCode settles. */
    close(): void;
}

export async function startCallbackServer(
    opts: CallbackServerOptions = {},
): Promise<CallbackServer> {
    const {
        host = "127.0.0.1",
        port = 0,
        path = "/callback",
        state,
        timeoutMs = 5 * 60_000,
    } = opts;

    let resolve!: (code: string) => void;
    let reject!: (err: Error) => void;
    const result = new Promise<string>((res, rej) => {
        resolve = res;
        reject = rej;
    });

    const server = createServer((req, res) => {
        const url = new URL(req.url ?? "/", `http://${host}`);
        if (url.pathname !== path) {
            res.writeHead(404).end();
            return;
        }

        const p = url.searchParams;
        const error = p.get("error");
        const code = p.get("code");

        if (error) {
            reply(res, 400, "Authorization failed. You can close this tab.");
            reject(new Error(`${error}: ${p.get("error_description") ?? "no description"}`));
        } else if (state !== undefined && p.get("state") !== state) {
            reply(res, 400, "State mismatch. You can close this tab.");
            reject(new Error("State mismatch — possible CSRF"));
        } else if (!code) {
            reply(res, 400, "No authorization code received.");
            reject(new Error("Callback did not include a code"));
        } else {
            reply(res, 200, "Authorization complete. You can close this tab.");
            resolve(code);
        }
    });

    // Bind before we know the port (relevant when port === 0).
    await new Promise<void>((res, rej) => {
        server.once("error", rej);
        server.listen(port, host, res);
    });

    const boundPort = (server.address() as AddressInfo).port;

    const timer = setTimeout(
        () => reject(new Error(`Timed out waiting for OAuth callback after ${timeoutMs} ms`)),
        timeoutMs,
    );
    timer.unref();

    const close = () => {
        clearTimeout(timer);
        server.closeAllConnections?.(); // keep-alive sockets would otherwise hold it open
        server.close();
    };

    // Tear down on both success and failure, without creating an unhandled rejection.
    result.then(close, close);

    return {
        redirectUri: `http://${host}:${boundPort}${path}`,
        waitForCode: () => result,
        close,
    };
}

function reply(res: ServerResponse, status: number, message: string): void {
    res.writeHead(status, { "content-type": "text/html; charset=utf-8" });
    res.end(
        `<!doctype html><meta charset="utf-8"><title>OAuth</title>` +
        `<p style="font:16px system-ui;padding:2rem">${message}</p>`,
    );
}

/* ---------------------------------------------------------------------------
   Usage
--------------------------------------------------------------------------- */

// import { randomBytes } from "node:crypto";
// import open from "open"; // or: spawn("open"|"xdg-open"|"start", [url])
//
// const state = randomBytes(16).toString("hex");
// const cb = await startCallbackServer({ port: 8080, state });
//
// const authUrl = new URL("https://developer.api.autodesk.com/authentication/v2/authorize");
// authUrl.searchParams.set("response_type", "code");
// authUrl.searchParams.set("client_id", process.env.APS_CLIENT_ID!);
// authUrl.searchParams.set("redirect_uri", cb.redirectUri);
// authUrl.searchParams.set("scope", "data:read");
// authUrl.searchParams.set("state", state);
// authUrl.searchParams.set("code_challenge", challenge);
// authUrl.searchParams.set("code_challenge_method", "S256");
//
// await open(authUrl.toString());
// const code = await cb.waitForCode(); // then exchange at /token with the verifier