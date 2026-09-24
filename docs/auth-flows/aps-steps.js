/*
 * APS-side steps shared by every flow page, so each APS_AUTH_MODE is described once. `p` maps
 * roles (server, browser, apsAuth, apsData, client) to the page's participant ids.
 */
(function () {
    "use strict";

    const TOKEN_URL = "https://developer.api.autodesk.com/authentication/v2/token";

    const colors = {
        client: "#6366f1",
        browser: "#64748b",
        server: "#10b981",
        loopback: "#f59e0b",
        auth0: "#eb5424",
        proxy: "#a855f7",
        apsAuth: "#0696d7",
        apsData: "#0e7490",
    };

    const phaseColors = {
        mcp: "#6366f1",
        signin: "#eb5424",
        aps: "#0696d7",
        data: "#0e7490",
        exchange: "#a855f7",
        retry: "#10b981",
    };

    /** 2LO: client credentials, one app-wide identity. */
    function appToken(f, p, { pickBody } = {}) {
        return f
            .self(p.server, "AppAuthProvider (2LO)", {
                title: "Resolve the app-wide APS identity",
                body:
                    pickBody ??
                    "<p><code>APS_AUTH_MODE=2lo</code> makes <code>createApsAuthProvider()</code> return an <code>AppAuthProvider</code>. " +
                        "It represents the <em>application</em>, not any user, so it's usable immediately — no sign-in.</p>",
                ref: "shared/src/auth/auth-provider-factory.ts:18",
            })
            .req(p.server, p.apsAuth, "POST /token client_credentials", {
                packet: "id:secret",
                title: "Request a 2-legged token",
                body: "<p>The client ID and secret go in an HTTP Basic header; the only scope these read-only tools need is <code>data:read</code>.</p>",
                code: `POST ${TOKEN_URL}\nAuthorization: Basic base64(client_id:client_secret)\n\ngrant_type=client_credentials&scope=data:read`,
                ref: "shared/src/auth/app-auth-provider.ts:22",
            })
            .res(p.apsAuth, p.server, "access_token", {
                packet: "2LO token",
                hold: [[p.server, "APS token · app"]],
                title: "App token issued",
                body:
                    "<p>No refresh token in 2LO — the provider simply asks again. It caches the token until 60 s before <code>expires_in</code>, " +
                    "so subsequent tool calls skip this round trip.</p>",
                code: `{ "access_token": "eyJ…", "token_type": "Bearer", "expires_in": 3599 }`,
                ref: "shared/src/auth/app-auth-provider.ts:23",
            });
    }

    /** SSA: a signed JWT assertion stands in for the client secret. */
    function serviceToken(f, p, { pickBody } = {}) {
        return f
            .self(p.server, "ServiceAuthProvider (SSA)", {
                title: "Resolve the service-account identity",
                body:
                    pickBody ??
                    "<p><code>APS_AUTH_MODE=ssa</code> returns a <code>ServiceAuthProvider</code>: a non-human Autodesk identity configured with " +
                        "<code>APS_SA_ID</code>, <code>APS_SA_KEY_ID</code> and <code>APS_SA_PRIVATE_KEY</code>. No browser, no client secret.</p>",
                ref: "shared/src/auth/auth-provider-factory.ts:25",
            })
            .self(p.server, "sign JWT assertion (RS256)", {
                title: "Sign a short-lived JWT assertion",
                body:
                    "<p>Proof of holding the service account's private key. <code>node:crypto</code> loads the PEM, so APS's PKCS#1 keys work as well as PKCS#8. " +
                    "The assertion is valid for only 5 minutes and carries a unique <code>jti</code>.</p>",
                code:
                    `header  { "alg": "RS256", "kid": APS_SA_KEY_ID }\n` +
                    `payload {\n  "iss": APS_CLIENT_ID,\n  "sub": APS_SA_ID,\n  "aud": "${TOKEN_URL}",\n  "scope": "data:read",\n  "jti": randomUUID(),\n  "iat": now, "exp": now + 5m\n}`,
                ref: "shared/src/auth/service-auth-provider.ts:52",
            })
            .req(p.server, p.apsAuth, "POST /token jwt-bearer", {
                packet: "JWT",
                title: "Exchange the assertion for a token",
                body: "<p>The JWT-bearer grant (RFC 7523). The signed assertion is the only credential sent.</p>",
                code: `POST ${TOKEN_URL}\n\ngrant_type=urn:ietf:params:oauth:grant-type:jwt-bearer\n&assertion=eyJhbGciOiJSUzI1NiIs…\n&scope=data:read`,
                ref: "shared/src/auth/service-auth-provider.ts:35",
            })
            .res(p.apsAuth, p.server, "access_token", {
                packet: "SSA token",
                hold: [[p.server, "APS token · SSA"]],
                title: "Service-account token issued",
                body:
                    "<p>The token acts as the service account's own Autodesk identity, so it sees exactly what that account was invited to. " +
                    "Cached like the 2LO token, until 60 s before expiry.</p>",
                ref: "shared/src/auth/service-auth-provider.ts:23",
            });
    }

    /** 3LO/PKCE: build the authorize URL. */
    function authUrl(f, p, pkce, { redirectUri, stateNote }) {
        return f.self(p.server, pkce ? "generateAuthUrl() + PKCE pair" : "generateAuthUrl(state)", {
            title: pkce ? "Build the authorize URL with a PKCE challenge" : "Build the authorize URL",
            hold: pkce ? [[p.server, "code_verifier"]] : [],
            body:
                (pkce
                    ? "<p>No client secret is configured, so this is a <em>public client</em>. A fresh <code>code_verifier</code> is generated (via <code>pkce-challenge</code>) " +
                      "and kept in memory; only its SHA-256 <code>code_challenge</code> goes into the URL.</p>"
                    : "<p>The provider was created with <code>APS_CLIENT_SECRET</code>, so this is a <em>confidential client</em>; the secret is used later, when redeeming the code.</p>") +
                `<p>${stateNote}</p>`,
            code:
                `https://developer.api.autodesk.com/authentication/v2/authorize\n  ?response_type=code\n  &client_id=APS_CLIENT_ID\n  &redirect_uri=${redirectUri}\n  &scope=data:read\n  &state=3f1c…` +
                (pkce ? `\n  &code_challenge=E9Melhoa…\n  &code_challenge_method=S256` : ""),
            ref: "shared/src/auth/three-legged-auth-provider.ts:42",
        });
    }

    /** 3LO/PKCE: the user's browser round trip with APS, ending in a redirect carrying `code`. */
    function authorize(f, p, { redirectLabel, redirectUri, pkce }) {
        return f
            .req(p.browser, p.apsAuth, "GET /authorize", {
                packet: pkce ? "challenge" : "state",
                title: "Browser opens the APS authorize endpoint",
                body: "<p>From here on the user interacts with Autodesk directly — the server never sees their password.</p>",
            })
            .res(p.apsAuth, p.browser, "Autodesk sign-in + consent", {
                title: "User signs in and grants consent",
                body: "<p>APS shows its login page (and consent screen for the requested <code>data:read</code> scope) for the Autodesk account.</p>",
            })
            .req(p.browser, p.apsAuth, "credentials + Allow", {
                title: "User approves",
            })
            .res(p.apsAuth, p.browser, `302 → ${redirectLabel}`, {
                packet: "code",
                title: "APS redirects back with an authorization code",
                body: "<p>The code is short-lived (5 minutes) and single-use. <code>state</code> is echoed back unchanged so the receiver can tie it to its own request.</p>",
                code: `HTTP/1.1 302 Found\nLocation: ${redirectUri}?code=Hk3Sm…&state=3f1c…`,
            });
    }

    /** 3LO/PKCE: redeem the code, store the token pair. */
    function exchangeCode(f, p, pkce, { holdLabel = "APS access + refresh" } = {}) {
        return f
            .req(p.server, p.apsAuth, "POST /token authorization_code", {
                packet: pkce ? "code+verifier" : "code+secret",
                drop: [[p.server, "code_verifier"]],
                title: "Redeem the code for tokens",
                body: pkce
                    ? "<p>PKCE proves this is the same party that started the login: APS hashes <code>code_verifier</code> and compares it with the earlier <code>code_challenge</code>. " +
                      "The verifier is single-use and is cleared immediately.</p>"
                    : "<p>As a confidential client, the server authenticates with its client secret.</p>",
                code: pkce
                    ? `POST ${TOKEN_URL}\n\ngrant_type=authorization_code&code=Hk3Sm…\n&redirect_uri=…&client_id=APS_CLIENT_ID\n&code_verifier=dBjftJeZ4CVP…`
                    : `POST ${TOKEN_URL}\nAuthorization: Basic base64(client_id:client_secret)\n\ngrant_type=authorization_code&code=Hk3Sm…&redirect_uri=…`,
                ref: "shared/src/auth/three-legged-auth-provider.ts:54",
            })
            .res(p.apsAuth, p.server, "access + refresh token", {
                packet: "tokens",
                hold: [[p.server, holdLabel]],
                title: "Per-user tokens issued",
                body:
                    "<p>Stored in the provider (expiry minus 60 s). From now on <code>getAccessToken()</code> refreshes automatically; APS rotates refresh tokens, " +
                    "so concurrent callers share one in-flight refresh. If a refresh fails, the session is dropped and the user is asked to sign in again.</p>",
                ref: ["shared/src/auth/three-legged-auth-provider.ts:78", "shared/src/auth/three-legged-auth-provider.ts:89"],
            });
    }

    /** The actual tool work: `list-projects` against the Data Management API. */
    function listProjects(f, p, { tokenNote } = {}) {
        return f
            .req(p.server, p.apsData, "GET /project/v1/hubs …", {
                packet: "Bearer",
                title: "Call the Data Management API",
                body:
                    "<p><code>list-projects</code> lists hubs, then (concurrently) each hub's projects. It only receives an <code>IAuthenticationProvider</code>, " +
                    `so the same tool code runs unchanged under every auth pattern.</p>${tokenNote ? `<p>${tokenNote}</p>` : ""}`,
                code: "GET https://developer.api.autodesk.com/project/v1/hubs\nGET https://developer.api.autodesk.com/project/v1/hubs/:hub_id/projects\nAuthorization: Bearer <APS access token>",
                ref: "shared/src/tools/list-projects.ts:8",
            })
            .res(p.apsData, p.server, "hubs + projects", {
                packet: "JSON",
                title: "APS returns the data",
                body: "<p>Whatever this APS identity is allowed to see — the app (2LO), the user (3LO/PKCE) or the service account (SSA).</p>",
            })
            .res(p.server, p.client, "tool result", {
                packet: "result",
                title: "Result returned to the MCP client",
                body: "<p>The hubs and projects are returned as a JSON text block for the model to use.</p>",
            });
    }

    window.ApsSteps = { colors, phaseColors, appToken, serviceToken, authUrl, authorize, exchangeCode, listProjects };
})();
