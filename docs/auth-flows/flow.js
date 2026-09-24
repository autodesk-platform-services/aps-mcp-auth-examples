/*
 * A tiny engine for animated OAuth flows over an architecture diagram. Each page places its
 * components (nodes) inside trust zones, defines per-mode steps, then calls `Flow.render(config)`;
 * connections are derived from the steps, and each step animates a message along one of them.
 * See local-stdio.html for an example.
 */
(function () {
    "use strict";

    const SVG_NS = "http://www.w3.org/2000/svg";
    const NODE_W = 170;
    const NODE_H = 56;
    /** Perpendicular offsets tried, in order, to route a connection around nodes in its way. */
    const BENDS = [0, 60, -60, 110, -110, 170, -170, 240, -240];

    const PAGES = [
        { href: "index.html", label: "Overview" },
        { href: "local-stdio.html", label: "Local · STDIO" },
        { href: "remote-auth0.html", label: "Remote · External IdP (Auth0)" },
        { href: "remote-proxy.html", label: "Remote · OAuth proxy" },
    ];

    const reducedMotion = matchMedia("(prefers-reduced-motion: reduce)").matches;

    function svg(tag, attrs, parent) {
        const node = document.createElementNS(SVG_NS, tag);
        for (const [key, value] of Object.entries(attrs ?? {})) {
            node.setAttribute(key, value);
        }
        parent?.appendChild(node);
        return node;
    }

    function el(tag, className, html) {
        const node = document.createElement(tag);
        if (className) node.className = className;
        if (html !== undefined) node.innerHTML = html;
        return node;
    }

    /** A rounded, text-sized label; `text` is measured after insertion so the pill fits it. */
    function pill(parent, x, y, text, className) {
        const g = svg("g", { class: className, transform: `translate(${x} ${y})` }, parent);
        const label = svg("text", { y: 4, "text-anchor": "middle" }, g);
        label.textContent = text;
        const w = label.getComputedTextLength() + 18;
        g.insertBefore(svg("rect", { x: -w / 2, y: -10, width: w, height: 20, rx: 10 }), label);
        return g;
    }

    /** Collects steps; each one inherits the most recently set phase. */
    function createBuilder() {
        const steps = [];
        let phase = null;
        const add = (step) => {
            steps.push({ phase, ...step });
            return api;
        };
        const api = {
            steps,
            phase(id) {
                phase = id;
                return api;
            },
            req: (from, to, label, opts) => add({ kind: "req", from, to, label, ...opts }),
            res: (from, to, label, opts) => add({ kind: "res", from, to, label, ...opts }),
            self: (at, label, opts) => add({ kind: "self", from: at, to: at, label, ...opts }),
            note: (label, opts) => add({ kind: "note", label, ...opts }),
        };
        return api;
    }

    // ---------- geometry ----------

    const quad = (p0, c, p2, t) => ({
        x: (1 - t) ** 2 * p0.x + 2 * (1 - t) * t * c.x + t ** 2 * p2.x,
        y: (1 - t) ** 2 * p0.y + 2 * (1 - t) * t * c.y + t ** 2 * p2.y,
    });

    /** Where the ray from a node's center toward `target` leaves its (slightly inflated) box. */
    function borderPoint(node, target) {
        const dx = target.x - node.x;
        const dy = target.y - node.y;
        const t = Math.min((node.w / 2 + 5) / Math.abs(dx || 1e-9), (node.h / 2 + 5) / Math.abs(dy || 1e-9));
        return { x: node.x + dx * t, y: node.y + dy * t };
    }

    function insideBox(p, node, pad) {
        return Math.abs(p.x - node.x) < node.w / 2 + pad && Math.abs(p.y - node.y) < node.h / 2 + pad;
    }

    /** A straight connection if nothing is in the way, otherwise the gentlest curve that avoids every other node. */
    function route(a, b, obstacles) {
        const dx = b.x - a.x;
        const dy = b.y - a.y;
        const len = Math.hypot(dx, dy);
        const mid = { x: (a.x + b.x) / 2, y: (a.y + b.y) / 2 };
        let best;
        for (const offset of BENDS) {
            const c = { x: mid.x - (dy / len) * offset, y: mid.y + (dx / len) * offset };
            const p0 = borderPoint(a, c);
            const p2 = borderPoint(b, c);
            best = { p0, c, p2 };
            let clear = true;
            for (let t = 0; t <= 1 && clear; t += 0.025) {
                const p = quad(p0, c, p2, t);
                clear = !obstacles.some((node) => insideBox(p, node, 12));
            }
            if (clear) break;
        }
        return best;
    }

    const easeInOut = (t) => (t < 0.5 ? 2 * t * t : 1 - (-2 * t + 2) ** 2 / 2);

    // ---------- page ----------

    function render(config) {
        const [W, H] = config.size;
        const nodes = new Map(config.nodes.map((n) => [n.id, { w: NODE_W, h: NODE_H, ...n }]));
        const clientIds = config.nodes.filter((n) => n.client).map((n) => n.id);
        const modeIds = Object.keys(config.modes);

        let mode = modeIds.includes(location.hash.slice(1)) ? location.hash.slice(1) : modeIds[0];
        let activeClient = clientIds[0];
        let steps = [];
        let edges = new Map();
        let current = -1;
        let playing = false;
        let timer;
        let frame;
        let speed = 1;

        /** Steps address "the" MCP client as `client`; that means whichever client card is selected. */
        const resolve = (id) => (id === "client" ? activeClient : id);
        const nodeOf = (id) => nodes.get(resolve(id));
        const edgeKey = (a, b) => [resolve(a), resolve(b)].sort().join("|");

        // ---------- skeleton ----------

        const app = document.getElementById("app");
        app.className = "page";

        const nav = el("nav", "nav");
        const here = location.pathname.split("/").pop() || "index.html";
        for (const page of PAGES) {
            const link = el("a", page.href === here ? "active" : "", page.label);
            link.href = page.href;
            nav.append(link);
        }

        const toolbar = el("div", "toolbar");
        const modesEl = el("div", "modes");
        modesEl.setAttribute("role", "group");
        modesEl.setAttribute("aria-label", "APS_AUTH_MODE");
        const modeButtons = new Map(
            modeIds.map((id, i) => {
                const b = el("button", "", config.modes[id].label);
                b.title = `APS_AUTH_MODE=${id} (key ${i + 1})`;
                b.onclick = () => (setMode(id), b.blur());
                modesEl.append(b);
                return [id, b];
            }),
        );

        const controls = el("div", "controls");
        const button = (html, title, onclick, className = "") => {
            const b = el("button", className, html);
            b.title = title;
            // Blur after clicking, so a later Space keypress means "play/pause", not "click again".
            b.onclick = () => (onclick(), b.blur());
            controls.append(b);
            return b;
        };
        button("⟲", "Restart (Home)", () => restart());
        button("◀", "Previous step (←)", () => goTo(current - 1));
        const playButton = button("▶ Play", "Play / pause (Space)", () => setPlaying(!playing), "primary");
        button("▶|", "Next step (→)", () => goTo(current + 1));

        const speedLabel = el("label", "", "Speed");
        const speedSelect = el("select");
        for (const value of [0.5, 1, 1.5, 2, 3]) {
            const option = el("option", "", `${value}×`);
            option.value = value;
            option.selected = value === 1;
            speedSelect.append(option);
        }
        speedSelect.onchange = () => {
            speed = Number(speedSelect.value);
            if (playing) schedule();
        };
        speedLabel.append(speedSelect);
        controls.append(speedLabel);

        const progress = el("div", "progress");
        const progressBar = el("div");
        progress.append(progressBar);
        toolbar.append(modesEl, controls, progress);

        const blurb = el("p", "mode-blurb");

        const stage = el("div", "stage");
        const diagram = el("div", "diagram");
        const root = svg("svg", { viewBox: `0 0 ${W} ${H}`, role: "img", "aria-label": `${config.title} architecture` });
        diagram.append(root);
        const side = el("div", "side");
        const panel = el("section", "panel");
        panel.setAttribute("aria-live", "polite");
        const stepList = el("ol", "step-list");
        side.append(panel, stepList);
        stage.append(diagram, side);

        const legend = el(
            "div",
            "legend",
            `<span><span class="swatch packet-swatch"></span>message in flight</span>
             <span><span class="swatch badge-swatch"></span>credential held by a component</span>
             <span><span class="swatch edge-swatch"></span>connection used so far</span>
             ${clientIds.length > 1 ? "<span>Click an MCP client to route the flow through it</span>" : ""}
             <span><kbd>←</kbd> <kbd>→</kbd> step · <kbd>Space</kbd> play · <kbd>1</kbd>–<kbd>${modeIds.length}</kbd> switch mode</span>`,
        );

        app.append(nav, el("h1", "", config.title), el("p", "subtitle", config.subtitle), toolbar, blurb, stage, legend);

        // ---------- static layers: zones and nodes ----------

        const defs = svg("defs", {}, root);
        const markerColors = new Set(config.nodes.map((n) => n.color));
        for (const color of markerColors) {
            const marker = svg(
                "marker",
                { id: `arrow-${color.slice(1)}`, viewBox: "0 0 10 10", refX: 8, refY: 5, markerWidth: 6, markerHeight: 6, orient: "auto-start-reverse" },
                defs,
            );
            svg("path", { d: "M0,0 L10,5 L0,10 z", fill: color }, marker);
        }

        const zoneLayer = svg("g", {}, root);
        for (const zone of config.zones) {
            const g = svg("g", { class: `zone ${zone.minor ? "minor" : ""}`, style: `--c:${zone.color}` }, zoneLayer);
            svg("rect", { x: zone.x, y: zone.y, width: zone.w, height: zone.h, rx: 14 }, g);
            svg("text", { x: zone.x + 14, y: zone.y + 22 }, g).textContent = zone.label;
        }

        const edgeLayer = svg("g", {}, root);
        const nodeLayer = svg("g", {}, root);
        const badgeLayer = svg("g", {}, root);
        const overlay = svg("g", { class: "overlay" }, root);

        for (const node of nodes.values()) {
            const g = svg("g", { class: `node ${node.client ? "client" : ""}`, style: `--c:${node.color}` }, nodeLayer);
            svg("rect", { x: node.x - node.w / 2, y: node.y - node.h / 2, width: node.w, height: node.h, rx: 10 }, g);
            svg("rect", { class: "stripe", x: node.x - node.w / 2, y: node.y - node.h / 2, width: 5, height: node.h, rx: 2 }, g);
            svg("text", { class: "n-label", x: node.x, y: node.y + (node.sub ? -3 : 5), "text-anchor": "middle" }, g).textContent = node.label;
            if (node.sub) svg("text", { class: "n-sub", x: node.x, y: node.y + 15, "text-anchor": "middle" }, g).textContent = node.sub;
            if (node.client) {
                const title = svg("title", {}, g);
                title.textContent = `Route the flow through ${node.label}`;
                g.addEventListener("click", () => {
                    activeClient = node.id;
                    drawEdges();
                    goTo(current, { animate: false });
                });
            }
            node.el = g;
        }

        // ---------- per-mode layers: connections and step list ----------

        function drawEdges() {
            edgeLayer.replaceChildren();
            edges = new Map();
            for (const step of steps) {
                if (step.kind !== "req" && step.kind !== "res") continue;
                const key = edgeKey(step.from, step.to);
                if (edges.has(key)) continue;
                const [aId, bId] = key.split("|");
                const a = nodes.get(aId);
                const b = nodes.get(bId);
                const obstacles = [...nodes.values()].filter((n) => n !== a && n !== b);
                const geometry = route(a, b, obstacles);
                const path = svg("path", { class: "edge", d: `M${geometry.p0.x},${geometry.p0.y} Q${geometry.c.x},${geometry.c.y} ${geometry.p2.x},${geometry.p2.y}` }, edgeLayer);
                edges.set(key, { aId, path, ...geometry });
            }
        }

        function drawStepList() {
            stepList.replaceChildren();
            let lastPhase;
            steps.forEach((step, i) => {
                if (step.phase && step.phase !== lastPhase) {
                    const phase = config.phases[step.phase];
                    stepList.append(el("li", "phase", `<span class="chip" style="--c:${phase.color}">${phase.label}</span>`));
                }
                lastPhase = step.phase;
                const item = el("li", "item", `<span class="n">${i + 1}</span><span>${step.label}</span>`);
                item.onclick = () => goTo(i);
                step.item = item;
                stepList.append(item);
            });
        }

        // ---------- state rendering ----------

        /** Credentials each node holds after the current step, from the steps' `hold`/`drop` lists. */
        function holdings() {
            const held = new Map();
            steps.slice(0, current + 1).forEach((step, i) => {
                for (const [id, label] of step.drop ?? []) {
                    const list = held.get(resolve(id));
                    if (list) held.set(resolve(id), list.filter((h) => h.label !== label));
                }
                for (const [id, label] of step.hold ?? []) {
                    const list = (held.get(resolve(id)) ?? []).filter((h) => h.label !== label);
                    held.set(resolve(id), [...list, { label, fresh: i === current }]);
                }
            });
            return held;
        }

        function drawBadges() {
            badgeLayer.replaceChildren();
            for (const [id, list] of holdings()) {
                const node = nodes.get(id);
                list.forEach((item, i) => {
                    const badge = pill(badgeLayer, node.x, node.y + node.h / 2 + 17 + i * 23, `🔑 ${item.label}`, "badge");
                    badge.style.setProperty("--c", node.color);
                    if (item.fresh && !reducedMotion) {
                        // Animate the pill's children, not the group: its position lives in the group's transform.
                        badge.firstChild.animate([{ transform: "scale(0.2)" }, { transform: "scale(1)" }], {
                            duration: 450,
                            delay: 700 / speed,
                            easing: "cubic-bezier(.3,1.6,.5,1)",
                            fill: "backwards",
                        });
                        badge.animate([{ opacity: 0 }, { opacity: 1 }], {
                            duration: 450,
                            delay: 700 / speed,
                            easing: "cubic-bezier(.3,1.6,.5,1)",
                            fill: "backwards",
                        });
                    }
                });
            }
        }

        function renderPanel() {
            panel.replaceChildren();
            const hint = el("div", "hint", "Press <kbd>Space</kbd> to play, or <kbd>→</kbd> to step through.");

            if (current < 0) {
                const m = config.modes[mode];
                panel.append(
                    el("div", "meta", `Overview · <span class="chip" style="--c:var(--accent)">APS_AUTH_MODE=${mode}</span>`),
                    el("h2", "", m.title ?? m.label),
                    el("div", "body", m.intro ?? `<p>${m.blurb}</p>`),
                    hint,
                );
                return;
            }

            const step = steps[current];
            const phase = config.phases[step.phase];
            panel.append(
                el(
                    "div",
                    "meta",
                    `Step ${current + 1} of ${steps.length}` + (phase ? ` <span class="chip" style="--c:${phase.color}">${phase.label}</span>` : ""),
                ),
                el("h2", "", step.title ?? step.label),
            );

            if (step.kind !== "note") {
                const from = nodeOf(step.from);
                const to = nodeOf(step.to);
                const dot = (n) => `<span class="dot" style="--c:${n.color}"></span>${n.label}`;
                panel.append(el("div", "route", step.kind === "self" ? `${dot(from)} <span>(internal)</span>` : `${dot(from)} <span>→</span> ${dot(to)}`));
            }
            if (step.body) panel.append(el("div", "body", step.body));
            if (step.code) {
                const pre = el("pre");
                pre.textContent = step.code;
                panel.append(pre);
            }
            for (const ref of [step.ref ?? []].flat()) {
                const link = el("a", "ref");
                // Pages live in docs/auth-flows/, so the repo root is two levels up.
                link.href = `../../${ref.replace(/:\d+$/, "")}`;
                link.textContent = ref;
                panel.append(link, el("br"));
            }
            if (current === steps.length - 1) {
                panel.append(el("div", "hint", "End of flow. Pick another mode above, or press <kbd>Home</kbd> to replay."));
            }
        }

        function highlight() {
            const step = steps[current];
            const involved = new Set(step && step.kind !== "note" ? [resolve(step.from), resolve(step.to)] : []);
            const used = new Set(steps.slice(0, current + 1).filter((s) => s.kind === "req" || s.kind === "res").map((s) => edgeKey(s.from, s.to)));

            for (const node of nodes.values()) {
                node.el.classList.toggle("active", involved.has(node.id));
                node.el.classList.toggle("dim", !!node.client && node.id !== activeClient);
            }
            for (const [key, edge] of edges) {
                edge.path.classList.toggle("used", used.has(key));
                edge.path.classList.remove("current", "res");
                edge.path.removeAttribute("marker-start");
                edge.path.removeAttribute("marker-end");
                edge.path.style.removeProperty("--c");
            }
            if (step && (step.kind === "req" || step.kind === "res")) {
                const edge = edges.get(edgeKey(step.from, step.to));
                const color = nodeOf(step.from).color;
                edge.path.classList.add("current");
                edge.path.classList.toggle("res", step.kind === "res");
                edge.path.style.setProperty("--c", color);
                // Paths run a→b; point the arrowhead at whichever end this message is headed for.
                edge.path.setAttribute(resolve(step.to) === edge.aId ? "marker-start" : "marker-end", `url(#arrow-${color.slice(1)})`);
            }

            steps.forEach((s, i) => {
                s.item.classList.toggle("done", i < current);
                s.item.classList.toggle("current", i === current);
            });
            steps[current]?.item.scrollIntoView({ block: "nearest", behavior: reducedMotion ? "auto" : "smooth" });
        }

        // ---------- animation ----------

        function animate() {
            cancelAnimationFrame(frame);
            overlay.replaceChildren();
            if (current < 0) return;

            const step = steps[current];
            const duration = 1000 / speed;

            if (step.kind === "note") {
                const banner = pill(overlay, W / 2, H - 24, step.label, "banner");
                if (!reducedMotion) banner.animate([{ opacity: 0 }, { opacity: 1 }], { duration: 400 });
                return;
            }

            const from = nodeOf(step.from);
            if (step.kind === "self") {
                const caption = pill(overlay, from.x, from.y - from.h / 2 - 16, step.label, "caption");
                caption.style.setProperty("--c", from.color);
                if (reducedMotion) return;
                caption.animate([{ opacity: 0 }, { opacity: 1 }], { duration: 300 });
                const ring = svg("rect", { class: "ring", x: -from.w / 2, y: -from.h / 2, width: from.w, height: from.h, rx: 10, style: `--c:${from.color}` }, overlay);
                ring.animate(
                    [
                        { transform: `translate(${from.x}px, ${from.y}px) scale(1)`, opacity: 0.9 },
                        { transform: `translate(${from.x}px, ${from.y}px) scale(1.25)`, opacity: 0 },
                    ],
                    { duration: duration * 1.1, iterations: 2, easing: "ease-out", fill: "forwards" },
                );
                return;
            }

            const edge = edges.get(edgeKey(step.from, step.to));
            const forward = resolve(step.from) === edge.aId;
            const at = (t) => quad(edge.p0, edge.c, edge.p2, forward ? t : 1 - t);

            const mid = at(0.5);
            const caption = pill(overlay, mid.x, mid.y - 22, step.label, "caption");
            caption.style.setProperty("--c", from.color);

            const packet = pill(overlay, at(0).x, at(0).y, step.packet ?? "•", "packet");
            packet.style.setProperty("--c", from.color);
            if (reducedMotion) {
                packet.setAttribute("transform", `translate(${at(1).x} ${at(1).y})`);
                return;
            }
            caption.animate([{ opacity: 0 }, { opacity: 1 }], { duration: 300 });

            const start = performance.now();
            const tick = (now) => {
                const t = Math.min(1, (now - start) / duration);
                const p = at(easeInOut(t));
                packet.setAttribute("transform", `translate(${p.x} ${p.y})`);
                if (t < 1) {
                    frame = requestAnimationFrame(tick);
                } else {
                    nodeOf(step.to).el.animate([{ opacity: 0.55 }, { opacity: 1 }], { duration: 350 });
                    packet.animate([{ opacity: 1 }, { opacity: 0 }], { duration: 500, delay: 300, fill: "forwards" });
                }
            };
            frame = requestAnimationFrame(tick);
        }

        // ---------- navigation ----------

        function goTo(index, { animate: animated = true } = {}) {
            current = Math.max(-1, Math.min(steps.length - 1, index));
            progressBar.style.width = `${((current + 1) / steps.length) * 100}%`;
            highlight();
            drawBadges();
            renderPanel();
            if (animated) {
                animate();
            } else {
                cancelAnimationFrame(frame);
                overlay.replaceChildren();
            }
            if (playing) schedule();
        }

        /** How long to linger on a step during playback: longer explanations get more reading time. */
        function dwell(step) {
            const textLength = (step.body ?? "").replace(/<[^>]+>/g, "").length;
            return (1800 + Math.min(3200, textLength * 13)) / speed;
        }

        function schedule() {
            clearTimeout(timer);
            if (!playing) return;
            if (current >= steps.length - 1) {
                setPlaying(false);
                return;
            }
            timer = setTimeout(() => goTo(current + 1), current < 0 ? 400 : dwell(steps[current]));
        }

        function setPlaying(value) {
            playing = value;
            playButton.innerHTML = playing ? "❚❚ Pause" : "▶ Play";
            if (playing && current >= steps.length - 1) {
                goTo(-1);
            } else {
                schedule();
            }
        }

        function restart() {
            setPlaying(false);
            goTo(-1);
        }

        function setMode(id) {
            mode = id;
            if (location.hash.slice(1) !== id) history.replaceState(null, "", `#${id}`);
            for (const [modeId, b] of modeButtons) {
                b.setAttribute("aria-pressed", String(modeId === id));
            }
            blurb.innerHTML = config.modes[id].blurb;

            const builder = createBuilder();
            config.build(id, builder);
            steps = builder.steps;

            setPlaying(false);
            drawEdges();
            drawStepList();
            goTo(-1);
        }

        document.addEventListener("keydown", (event) => {
            if (event.target.closest?.("select, input, textarea") || event.metaKey || event.ctrlKey || event.altKey) return;
            const modeIndex = Number(event.key) - 1;
            if (event.key === "ArrowRight") goTo(current + 1);
            else if (event.key === "ArrowLeft") goTo(current - 1);
            else if (event.key === " ") setPlaying(!playing);
            else if (event.key === "Home") restart();
            else if (event.key === "End") goTo(steps.length - 1);
            else if (modeIds[modeIndex]) setMode(modeIds[modeIndex]);
            else return;
            event.preventDefault();
        });

        window.addEventListener("hashchange", () => {
            const id = location.hash.slice(1);
            if (modeIds.includes(id) && id !== mode) setMode(id);
        });

        setMode(mode);
    }

    window.Flow = { render };
})();
