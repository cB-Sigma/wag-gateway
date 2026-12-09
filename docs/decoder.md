---
hide:
  - toc
---

# WAG decoder

Paste a Workload Authorization Grant (WAG) to see its header and claims and every rule it breaks. Optionally verify
its signature against the issuer's keys.

!!! info "Everything runs in this page"
    The decoder is wag-gateway's own Go validator compiled to WebAssembly. **Your token never leaves this page:**
    nothing you type is sent anywhere. The only request the decoder itself makes is the optional "Fetch keys" button,
    which asks the issuer for its public keys when you click it. (The site theme separately loads the repository's
    star count from GitHub; that request carries nothing from this page.) Grants are bearer credentials; even so,
    prefer expired ones.

<div class="wag-tool" markdown="0">
  <label for="wag-token"><b>Grant</b> (compact JWS)</label>
  <textarea id="wag-token" rows="6" spellcheck="false" placeholder="eyJhbGciOiJFUzI1NiIsInR5cCI6Im9hdXRoLXdhZytqd3QiLC..."></textarea>
  <label for="wag-aud"><b>Your authorization server's issuer</b> (expected <code>aud</code>, optional for decoding)</label>
  <input id="wag-aud" type="url" placeholder="https://auth.example.com">
  <p><button id="wag-decode" class="md-button md-button--primary" disabled>Loading…</button></p>
  <div id="wag-findings"></div>
  <details id="wag-decoded-box"><summary>Header and claims</summary><pre id="wag-decoded"></pre></details>

  <h2>Verify the signature</h2>
  <label for="wag-iss"><b>Trusted issuer</b> (filled from the grant's <code>iss</code>; change it to what you trust)</label>
  <input id="wag-iss" type="url" placeholder="https://identity.anthropic.com/issuers/iss_...">
  <label for="wag-jwks"><b>Issuer JWK Set</b></label>
  <textarea id="wag-jwks" rows="5" spellcheck="false" placeholder='{"keys":[...]}'></textarea>
  <p><button id="wag-fetch" class="md-button">Fetch keys from the issuer</button>
     <small>Requests <code>&lt;issuer&gt;/.well-known/openid-configuration</code> and its <code>jwks_uri</code>. Some issuers do not allow
     browser requests (CORS); then paste the JWK Set.</small></p>
  <label for="wag-profile"><b>Profile</b></label>
  <select id="wag-profile"><option value="wag">WAG (Claude Managed Agents and the draft)</option><option value="claude-tag">Claude Tag</option></select>
  <label for="wag-tenant"><b>Pinned tenant</b> (claim=value, required for Claude Tag)</label>
  <input id="wag-tenant" type="text" placeholder="tenant=org_01...">
  <p><button id="wag-verify" class="md-button md-button--primary" disabled>Verify</button></p>
  <div id="wag-result"></div>
</div>

<style>
.wag-tool label { display:block; margin-top:.8rem; }
.wag-tool textarea, .wag-tool input, .wag-tool select { width:100%; box-sizing:border-box; font-family:var(--md-code-font-family); font-size:.75rem;
  padding:.4rem; border:1px solid var(--md-default-fg-color--lighter); border-radius:.2rem; background:var(--md-default-bg-color); color:var(--md-default-fg-color); }
.wag-finding { padding:.3rem .5rem; margin:.2rem 0; border-left:.25rem solid; font-size:.75rem; }
.wag-error { border-color:#d32f2f; } .wag-warning { border-color:#f9a825; } .wag-info { border-color:#1976d2; } .wag-ok { border-color:#2e7d32; }
.wag-finding code { font-size:.7rem; }
</style>

<script src="../assets/wag/wasm_exec.js"></script>
<script>
(function () {
  const $ = (id) => document.getElementById(id);
  const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
  const row = (cls, code, msg) => `<div class="wag-finding wag-${cls}"><b>${esc(cls.toUpperCase())}</b> <code>${esc(code)}</code> ${esc(msg)}</div>`;

  const go = new Go();
  WebAssembly.instantiateStreaming(fetch("../assets/wag/wag.wasm"), go.importObject).then((r) => {
    go.run(r.instance);
    $("wag-decode").disabled = false; $("wag-decode").textContent = "Decode";
    $("wag-verify").disabled = false;
  }).catch((e) => { $("wag-decode").textContent = "Could not load the decoder: " + e; });

  $("wag-decode").addEventListener("click", () => {
    const r = JSON.parse(wagInspect($("wag-token").value, $("wag-aud").value));
    $("wag-findings").innerHTML = r.findings.length
      ? r.findings.map((f) => row(f.severity, f.code, f.message)).join("")
      : row("ok", "no_findings", "No rule broken (signature not verified yet).");
    $("wag-decoded").textContent = JSON.stringify({ header: r.header, claims: r.claims, times: r.times }, null, 2);
    $("wag-decoded-box").open = true;
    if (r.claims && typeof r.claims.iss === "string" && !$("wag-iss").value) $("wag-iss").value = r.claims.iss;
    if (r.claims && r.claims.iss === "https://identity.anthropic.com/agents") $("wag-profile").value = "claude-tag";
  });

  $("wag-fetch").addEventListener("click", async () => {
    const iss = $("wag-iss").value.trim().replace(/\/$/, "");
    if (!iss.startsWith("https://")) { $("wag-result").innerHTML = row("error", "issuer", "The issuer must be an https URL."); return; }
    try {
      const md = await (await fetch(iss + "/.well-known/openid-configuration", { credentials: "omit" })).json();
      if (md.issuer !== $("wag-iss").value.trim()) throw new Error("the discovery document names issuer " + md.issuer);
      if (!String(md.jwks_uri).startsWith("https://")) throw new Error("jwks_uri is not https");
      const jwks = await (await fetch(md.jwks_uri, { credentials: "omit" })).json();
      $("wag-jwks").value = JSON.stringify(jwks, null, 2);
      $("wag-result").innerHTML = row("info", "keys", "Fetched " + (jwks.keys || []).length + " key(s) from " + md.jwks_uri);
    } catch (e) {
      $("wag-result").innerHTML = row("warning", "fetch", "Could not fetch keys (" + e.message + "). The issuer may not allow browser requests; paste the JWK Set instead.");
    }
  });

  $("wag-verify").addEventListener("click", () => {
    const [tc, tv] = $("wag-tenant").value.split("=");
    const r = JSON.parse(wagVerify($("wag-token").value, $("wag-jwks").value, $("wag-iss").value, $("wag-aud").value,
      $("wag-profile").value, (tc || "").trim(), (tv || "").trim()));
    $("wag-result").innerHTML = r.valid
      ? row("ok", "valid", "Signature and claims are valid for agent " + JSON.stringify(r.agent) + ", expires " + r.expires_at + ". (Replay is not checked here.)")
      : row("error", r.reason || r.error, r.description);
  });
})();
</script>
