// Renders docs/media/architecture.png (deviceScaleFactor 2): the one diagram
// for the README, the docs home and How it works.
//
// Layout, top to bottom: the managed issuers (agent platforms, company
// sign-in), the callers, then everything you run (self-hosted): the systems
// the gateway asks on the left, wag-gateway in the middle, your servers and
// APIs on the right; managed clouds at the bottom. One key path is drawn in
// rust (Alice's app getting an SSH certificate), numbered 1 to 5; the agent
// working on its own mirrors it in grey.
//
// Text only, no icons. Every position is computed here; the page checks
// itself for text overflowing a box and for overlapping labels.
//
//   node scripts/diagram/render.cjs
const fs = require("fs");
const path = require("path");
const { chromium } = require("playwright");

const C = {
  bg: "#f7f5f2", ink: "#1f2933", sub: "#6b7280", line: "#8fa3b0", arrow: "#64748b",
  self: "#eef3f6", pillSelf: "#4f6d86", managed: "#c2714f", managedFill: "#fbf1ec", pillManaged: "#b5532e",
  hub: "#3b5f6b", tile: "#4d6f7a", rust: "#b5532e",
};

// Grid
const W = 1600;
const R = { x0: 32, x1: 1568 };                 // region edges
const L = { x0: 48, x1: 348 };                  // left column (systems the gateway asks)
const HUB = { x0: 504, x1: 1096, y0: 336, y1: 806 };
const RC = { x0: 1252, x1: 1552 };              // right column (your servers and APIs)
const MID = (HUB.x0 + HUB.x1) / 2;              // 800: the issuer-keys line
const TOP = { y0: 24, y1: 128 };                // managed region, top
const ISS = { y0: 40, y1: 112 };                // issuer boxes
const CALL = { y0: 168, y1: 240 };              // caller boxes
const SELF = { y0: 296, y1: HUB.y1 + 24 };              // self-hosted region
const BOT = { y0: SELF.y1 + 48, y1: SELF.y1 + 152 };              // managed region, bottom
const CLOUD = { y0: BOT.y0 + 16, y1: BOT.y1 - 16 };
const H = BOT.y1 + 24;
const LEFTHALF = { x0: 48, x1: MID - 80 }, RIGHTHALF = { x0: MID + 80, x1: 1552 };
const KEYX = [MID - 40, MID + 40];             // one issuer-keys line per issuer

// Left column: five systems, evenly spaced over the hub's height; the policy engine first, as it is asked first.
const leftBoxes = [
  { t: "Your policy engine:", d: "OPA, Cedar… via AuthZEN", out: ["allowed?"], back: "yes / no" },
  { t: "HashiCorp Vault", d: "secrets and SSH CA", key: true,
    out: ["asks for a credential", 3], back: "token or SSH certificate" },
  { t: "OpenBao", d: "secrets and SSH CA", out: ["asks for a credential"], back: "token or SSH certificate" },
  { t: "Keycloak", d: "identity provider", out: ["asks for a credential"], back: "Keycloak token" },
  { t: "Ory Hydra", d: "OAuth server", out: ["asks for a credential"], back: "Hydra token" },
];
const lbH = 76, lbGap = (HUB.y1 - HUB.y0 - 5 * lbH) / 4;
leftBoxes.forEach((b, i) => { b.y0 = HUB.y0 + i * (lbH + lbGap); b.y1 = b.y0 + lbH; });

// Right column: your servers and APIs, in a group.
const GRP = { x0: RC.x0, x1: RC.x1, y0: HUB.y0, y1: HUB.y1 };
const rightBoxes = [
  { t: "SSH servers", d: "trust the Vault/OpenBao SSH CA", key: true },
  { t: "MCP servers", d: "check its tokens", keys: true },
  { t: "Kubernetes", d: "the API server checks its tokens", keys: true },
  { t: "APIs", d: "check its tokens, or the cloud's", keys: true },
];
const rbTop = GRP.y0 + 40, rbBot = GRP.y1 - 16, rbGap = 16;
const rbH = (rbBot - rbTop - 3 * rbGap) / 4;
rightBoxes.forEach((b, i) => { b.y0 = rbTop + i * (rbH + rbGap); b.y1 = b.y0 + rbH; });

// Bottom: managed clouds, each reached by a straight vertical pair from the hub.
const clouds = [
  { t: "Microsoft Entra ID", d: "through the gateway's federated credential", x0: 48, x1: 600,
    down: [540, "its federated<br>credential"], up: [576, "Entra token"] },
  { t: "AWS IAM (STS)", d: "temporary credentials for an IAM role", x0: 632, x1: 968,
    down: [764, "web identity<br>token it signs"], up: [836, "temporary<br>credentials"] },
  { t: "Google Cloud", d: "Workload Identity Federation", x0: 1000, x1: 1552,
    down: [1032, "JWT it signs"], up: [1068, "short-lived<br>token"] },
];

const xs = {
  grey1: 404, rust1: 1196,                       // issuer -> caller
  grey4: 540, grey2: 640, rust2: 960, rust4: 1120, // caller <-> hub
  rust5: 1434,                                   // caller -> SSH servers
};

const num = (n, grey) => `<span class="num${grey ? " g" : ""}">${n}</span>`;
const box = (x0, y0, x1, y1, t, d, cls = "") =>
  `<div class="box ${cls}" style="left:${x0}px;top:${y0}px;width:${x1 - x0}px;height:${y1 - y0}px"><div class="t">${t}</div><div class="d">${d}</div></div>`;
// A label anchored at (x, y): align "l" starts at x, "r" ends at x, "c" is centred on x.
const lab = (x, y, html, align = "l", cls = "") => {
  const pos = align === "l" ? `left:${x}px` : align === "r" ? `right:${W - x}px` : `left:${x}px;transform:translateX(-50%)`;
  return `<div class="lbl ${cls} a${align}" style="${pos};top:${y}px">${html}</div>`;
};

const tiles = [
  "Agent grants (WAG)", "Person grants (ID-JAG)",
  "Client authentication", "Your rules",
  "Replay protection", "Audit log",
  "Own signed tokens", "SSH certificates",
  "Cloud credentials", "Conformance suite",
];
const behaves = [
  "Never forwards the grant.",
  "Every credential is short-lived.",
  "Your policy engine can only narrow your rules.",
  "Fails closed on any error.",
  "Logs which agent, or which person via which app.",
];

// Arrows (SVG). h = horizontal, v = vertical; dashed for key fetches.
const A = [];
const line = (x1, y1, x2, y2, kind = "g") => A.push({ x1, y1, x2, y2, kind });
// 1: issuer -> caller
line(xs.grey1, ISS.y1, xs.grey1, CALL.y0 - 1, "g");
line(xs.rust1, ISS.y1, xs.rust1, CALL.y0 - 1, "r");
// 2 / 4: caller <-> hub
line(xs.grey2, CALL.y1, xs.grey2, HUB.y0 - 1, "g");
line(xs.grey4, HUB.y0, xs.grey4, CALL.y1 + 1, "g");
line(xs.rust2, CALL.y1, xs.rust2, HUB.y0 - 1, "r");
line(xs.rust4, HUB.y0, xs.rust4, CALL.y1 + 1, "r");
// 5: caller -> SSH servers
line(xs.rust5, CALL.y1, xs.rust5, rightBoxes[0].y0 - 1, "r");
// issuer public keys: one dashed line up from the hub, branching to both issuers
const keyY = (ISS.y0 + ISS.y1) / 2;
// (drawn as two segments each, so the label check sees the real lines)
A.push({ path: `M${KEYX[0]},${HUB.y0} V${keyY - 0.6}`, kind: "d" });
line(KEYX[0] + 0.6, keyY, LEFTHALF.x1 + 1, keyY, "d");
A.push({ path: `M${KEYX[1]},${HUB.y0} V${keyY - 0.6}`, kind: "d" });
line(KEYX[1] - 0.6, keyY, RIGHTHALF.x0 - 1, keyY, "d");
// left column: out (hub -> system) and back (system -> hub)
leftBoxes.forEach((b) => {
  const k = b.key ? "r" : "g";
  line(HUB.x0, b.y0 + 26, L.x1 + 1, b.y0 + 26, k);
  line(L.x1, b.y0 + 50, HUB.x0 - 1, b.y0 + 50, k);
});
// right column: servers fetch the gateway's public keys
rightBoxes.forEach((b) => { if (b.keys) line(RC.x0 + 16, (b.y0 + b.y1) / 2, HUB.x1 + 1, (b.y0 + b.y1) / 2, "d"); });
// bottom: hub -> cloud, cloud -> hub
clouds.forEach((c) => {
  line(c.down[0], HUB.y1, c.down[0], CLOUD.y0 - 1, "g");
  line(c.up[0], CLOUD.y0, c.up[0], HUB.y1 + 1, "g");
});

const svg = `<svg width="${W}" height="${H}" style="position:absolute;left:0;top:0" xmlns="http://www.w3.org/2000/svg">
  <defs>
    ${[["g", C.arrow], ["r", C.rust], ["d", C.arrow]].map(([id, c]) =>
      `<marker id="m${id}" viewBox="0 0 10 10" refX="10" refY="5" markerUnits="userSpaceOnUse" markerWidth="8" markerHeight="8" orient="auto"><path d="M0,1 L10,5 L0,9 z" fill="${c}"/></marker>`).join("")}
  </defs>
  ${A.map((a) => {
    const stroke = a.kind === "r" ? C.rust : C.arrow;
    const w = a.kind === "r" ? 2 : 1.25;
    const dash = a.kind === "d" ? ` stroke-dasharray="5 4"` : "";
    if (a.path) return `<path d="${a.path}" stroke="${stroke}" stroke-width="${w}" fill="none"${dash}/>`;
    return `<line x1="${a.x1}" y1="${a.y1}" x2="${a.x2}" y2="${a.y2}" stroke="${stroke}" stroke-width="${w}"${dash} marker-end="url(#m${a.kind})"/>`;
  }).join("\n  ")}
</svg>`;

const html = `<!doctype html><html><head><meta charset="utf-8"><style>
  * { box-sizing: border-box; }
  body { margin: 0; width: ${W}px; height: ${H}px; background: ${C.bg}; position: relative; overflow: hidden;
         font-family: Inter, "Helvetica Neue", Arial, sans-serif; color: ${C.ink}; -webkit-font-smoothing: antialiased; }
  .region { position: absolute; border-radius: 12px; }
  .self { background: ${C.self}; border: 1.5px solid ${C.line}; }
  .managed { background: ${C.managedFill}; border: 1.5px dashed ${C.managed}; }
  .pill { position: absolute; height: 20px; line-height: 20px; padding: 0 10px; border-radius: 10px; color: #fff;
          font-size: 10px; font-weight: 700; letter-spacing: .12em; text-transform: uppercase; }
  .box { position: absolute; background: #fff; border: 1.5px solid ${C.line}; border-radius: 6px; padding: 0 14px;
         display: flex; flex-direction: column; justify-content: center; overflow: hidden; }
  .box.dash { border-style: dashed; }
  .box.key { border: 2px solid ${C.rust}; }
  .box.key.dash { border-style: dashed; }
  .box.solid { background: ${C.rust}; border-color: ${C.rust}; }
  .box.solid .t, .box.solid .d { color: #fff; }
  .t { font-size: 15px; font-weight: 700; line-height: 20px; white-space: nowrap; }
  .d { font-size: 12px; color: ${C.sub}; line-height: 16px; margin-top: 2px; white-space: nowrap; }
  .grp { position: absolute; background: #fbfcfd; border: 1.5px solid ${C.line}; border-radius: 8px; }
  .cap { position: absolute; font-size: 10px; font-weight: 700; letter-spacing: .12em; text-transform: uppercase; color: ${C.sub}; white-space: nowrap; }
  .hub { position: absolute; background: ${C.hub}; border-radius: 10px; color: #fff; padding: 22px 24px; }
  .hub h1 { margin: 0; font-size: 22px; font-weight: 700; line-height: 28px; letter-spacing: -.01em; }
  .hub .lead { font-size: 13px; line-height: 18px; color: #d7e3e7; margin-top: 2px; }
  .hub .h { font-size: 10px; font-weight: 700; letter-spacing: .14em; text-transform: uppercase; color: #b9ccd2; margin: 18px 0 8px; }
  .tiles { display: grid; grid-template-columns: 1fr 1fr; gap: 8px; }
  .tile { background: ${C.tile}; border-radius: 5px; height: 34px; line-height: 34px; padding: 0 12px; font-size: 13px; font-weight: 700; white-space: nowrap; overflow: hidden; }
  .hub ul { margin: 0; padding: 0; list-style: none; }
  .hub li { font-size: 13px; line-height: 20px; color: #eef4f6; white-space: nowrap; }
  .hub li::before { content: ""; display: inline-block; width: 5px; height: 5px; border-radius: 3px; background: #9fbcc5; margin: 0 9px 2px 1px; }
  .lbl { position: absolute; font-size: 11.5px; line-height: 15px; color: #475569; white-space: nowrap; display: flex; align-items: center; gap: 5px; }
  .lbl.ar { text-align: right; flex-direction: row-reverse; }
  .lbl.r { color: ${C.rust}; font-weight: 600; }
  .lbl .tx { display: block; }
  .num { display: inline-flex; align-items: center; justify-content: center; width: 16px; height: 16px; border-radius: 8px;
         background: ${C.rust}; color: #fff; font-size: 10px; font-weight: 700; flex: none; }
  .num.g { background: ${C.arrow}; }
</style></head><body>

<div class="region managed" style="left:${R.x0}px;top:${TOP.y0}px;width:${R.x1 - R.x0}px;height:${TOP.y1 - TOP.y0}px"></div>
<div class="region self" style="left:${R.x0}px;top:${SELF.y0}px;width:${R.x1 - R.x0}px;height:${SELF.y1 - SELF.y0}px"></div>
<div class="region managed" style="left:${R.x0}px;top:${BOT.y0}px;width:${R.x1 - R.x0}px;height:${BOT.y1 - BOT.y0}px"></div>

${box(LEFTHALF.x0, ISS.y0, LEFTHALF.x1, ISS.y1, "Agent platforms", "Claude Managed Agents, Claude Tag, Defakto or your own: sign a grant (WAG) naming one agent", "dash")}
${box(RIGHTHALF.x0, ISS.y0, RIGHTHALF.x1, ISS.y1, "Company sign-in", "Okta, Entra ID or your own. Alice signs in once; it signs a grant (ID-JAG) naming her and the app", "dash key")}
${box(LEFTHALF.x0, CALL.y0, LEFTHALF.x1, CALL.y1, "AI agent (triage-bot)", "works on its own; holds no stored keys")}
${box(RIGHTHALF.x0, CALL.y0, RIGHTHALF.x1, CALL.y1, "App or agent (desk-agent)", "acts for Alice; authenticates as itself; holds none of her passwords or keys", "solid")}

${leftBoxes.map((b) => box(L.x0, b.y0, L.x1, b.y1, b.t, b.d, b.key ? "key" : "")).join("\n")}

<div class="grp" style="left:${GRP.x0}px;top:${GRP.y0}px;width:${GRP.x1 - GRP.x0}px;height:${GRP.y1 - GRP.y0}px"></div>
<div class="cap" id="grpcap" style="left:${GRP.x0 + 16}px;top:${GRP.y0 + 14}px">Your servers and APIs</div>
${rightBoxes.map((b) => box(RC.x0 + 16, b.y0, RC.x1 - 16, b.y1, b.t, b.d, b.key ? "key" : "")).join("\n")}

<div class="hub" style="left:${HUB.x0}px;top:${HUB.y0}px;width:${HUB.x1 - HUB.x0}px;height:${HUB.y1 - HUB.y0}px">
  <h1>wag-gateway</h1>
  <div class="lead">trades a signed ID for a short-lived credential</div>
  <div class="h">What it does</div>
  <div class="tiles">${tiles.map((t) => `<div class="tile">${t}</div>`).join("")}</div>
  <div class="h">How it behaves</div>
  <ul>${behaves.map((s) => `<li>${s}</li>`).join("")}</ul>
</div>

${clouds.map((c) => box(c.x0, CLOUD.y0, c.x1, CLOUD.y1, c.t, c.d, "dash")).join("\n")}

${svg}

<div class="pill" id="pilltop" style="right:${W - R.x1 + 16}px;top:${TOP.y0 - 10}px;background:${C.pillManaged}">Managed</div>
<div class="pill" id="pillself" style="right:${W - R.x1 + 16}px;top:${SELF.y0 - 10}px;background:${C.pillSelf}">Self-hosted</div>
<div class="pill" id="pillbot" style="right:${W - R.x1 + 16}px;top:${BOT.y0 - 10}px;background:${C.pillManaged}">Managed</div>

${lab(xs.grey1 + 8, 137, `${num(1, 1)}<span class="tx">signed ID</span>`)}
${lab(xs.rust1 + 8, 137, `${num(1)}<span class="tx">signed ID naming Alice</span>`, "l", "r")}
${lab(KEYX[0] - 8, 131, `<span class="tx">the gateway fetches<br>their public keys</span>`, "r")}
${lab(KEYX[1] + 8, 131, `<span class="tx">the gateway fetches<br>its public keys</span>`)}

${lab(xs.grey4 - 8, 254, `<span class="tx">credential<br>back</span>${num(4, 1)}`, "r")}
${lab(xs.grey2 + 8, 254, `${num(2, 1)}<span class="tx">presents it</span>`)}
${lab(xs.rust2 + 8, 254, `${num(2)}<span class="tx">presents it, then<br>an SSH public key</span>`, "l", "r")}
${lab(xs.rust4 + 8, 254, `${num(4)}<span class="tx">credential back</span>`, "l", "r")}
${lab(xs.rust5 - 8, 254, `<span class="tx">uses it</span>${num(5)}`, "r", "r")}

${leftBoxes.map((b) => {
  const k = b.key ? "r" : "";
  const [o, n] = b.out;
  return lab((L.x1 + HUB.x0) / 2, b.y0 + 7, `${n ? num(n) : ""}<span class="tx">${o}</span>`, "c", k) +
    lab((L.x1 + HUB.x0) / 2, b.y0 + 54, `<span class="tx">${b.back}</span>`, "c", k);
}).join("\n")}

${rightBoxes.filter((b) => b.keys).map((b) =>
  lab((HUB.x1 + RC.x0) / 2, (b.y0 + b.y1) / 2 - 34, `<span class="tx">fetch the gateway's<br>public keys</span>`, "c")).join("\n")}

${clouds.map((c) =>
  lab(c.down[0] - 8, SELF.y1 + 5, `<span class="tx">${c.down[1]}</span>`, "r") +
  lab(c.up[0] + 8, SELF.y1 + 5, `<span class="tx">${c.up[1]}</span>`, "l")).join("\n")}
</body></html>`;

(async () => {
  const out = path.join(dir(), "..", "..", "docs", "media", "architecture.png");
  fs.writeFileSync(path.join(dir(), "architecture.html"), html);
  const browser = await chromium.launch();
  const page = await browser.newPage({ viewport: { width: W, height: H }, deviceScaleFactor: 2 });
  await page.setContent(html);
  await page.evaluate(() => document.fonts.ready);
  // Self-check: no text overflowing a box, no label overlapping a box or another label.
  const problems = await page.evaluate(() => {
    const p = [];
    const r = (e) => e.getBoundingClientRect();
    const hit = (a, b) => a.left < b.right && b.left < a.right && a.top < b.bottom && b.top < a.bottom;
    for (const e of document.querySelectorAll(".box, .tile, .hub, .hub li")) {
      if (e.scrollWidth > e.clientWidth + 1 || e.scrollHeight > e.clientHeight + 1) p.push("overflow: " + e.textContent.trim().slice(0, 40));
    }
    for (const b of document.querySelectorAll(".box")) {
      for (const c of b.children) if (r(c).right > r(b).right - 10) p.push("tight: " + c.textContent.slice(0, 40));
    }
    const lbls = [...document.querySelectorAll(".lbl, .pill, .cap")];
    const solids = [...document.querySelectorAll(".box, .hub, .pill, .cap")];
    lbls.forEach((a, i) => {
      for (const b of lbls.slice(i + 1)) if (hit(r(a), r(b))) p.push("labels overlap: " + a.textContent + " / " + b.textContent);
      if (a.classList.contains("lbl")) for (const b of solids) if (hit(r(a), r(b))) p.push("label on box: " + a.textContent + " / " + b.textContent.slice(0, 30));
    });
    // Labels must not sit on an arrow line.
    for (const l of document.querySelectorAll("svg > line, svg > path")) {
      const lb = r(l);
      for (const a of document.querySelectorAll(".lbl")) if (hit(r(a), { left: lb.left - 2, right: lb.right + 2, top: lb.top - 2, bottom: lb.bottom + 2 })) p.push("label on arrow: " + a.textContent);
    }
    const cap = r(document.getElementById("grpcap")), pill = r(document.getElementById("pillself"));
    p.push(`info: group caption ends at ${Math.round(cap.right)}, self-hosted pill starts at ${Math.round(pill.left)}`);
    return p;
  });
  for (const m of problems) console.log(m);
  await page.screenshot({ path: out });
  await browser.close();
  console.log("wrote docs/media/architecture.png");
})();

function dir() { return __dirname; }
