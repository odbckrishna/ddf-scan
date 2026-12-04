/* DDF-Paw — single-page UI. Talks only to this server's /api. Repository-supplied text is
 * always inserted with text nodes (never innerHTML). */
(function () {
  "use strict";

  const app = document.getElementById("app");
  const C = window.Charts;
  const state = {
    meta: null, scanId: null, scan: null, report: null, byId: {}, tab: "overview",
    azureToken: null, azureRefreshToken: null, azureExpiresAt: 0, azureRefreshPromise: null,
    // GitHub sign-in (device flow): kept in this tab's memory only, sent only to this server.
    githubToken: null, githubLogin: null,
    poll: null, open: new Set(), f: {},
    // Reviewer verdicts per scan: vmap[scanId][itemId] = {verdict, note, updated_at}.
    vmap: {},
    // Consolidated (multi-repository) report.
    batchId: null, batch: null, breport: null, btab: "overview", bf: {}, bkeys: {}, bchecks: {}, brepos: {}, bpartial: false, bdirty: false,
    // Home screen: platform (azure | github), mode, and the Azure DevOps / GitHub browsers.
    platform: null, homeMode: null, browse: null, ghBrowse: null,
  };
  const vOf = (sid) => state.vmap[sid] || (state.vmap[sid] = {});

  // ================================================================== helpers
  function h(tag, attrs, ...kids) {
    const el = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs || {})) {
      if (v === null || v === undefined || v === false) continue;
      if (k === "class") el.className = v;
      else if (k === "style") Object.assign(el.style, v);
      else if (k === "dataset") Object.assign(el.dataset, v);
      else if (k.startsWith("on") && typeof v === "function") el.addEventListener(k.slice(2), v);
      else el.setAttribute(k, v === true ? "" : String(v));
    }
    for (const kid of kids.flat(Infinity)) {
      if (kid === null || kid === undefined || kid === false) continue;
      el.append(kid instanceof Node ? kid : document.createTextNode(String(kid)));
    }
    return el;
  }

  function put(el, ...kids) {
    el.replaceChildren(...kids.flat(Infinity).filter((k) => k !== null && k !== undefined && k !== false));
    return el;
  }

  const ICONS = {
    check: "M20 6 9 17l-5-5",
    x: "M18 6 6 18M6 6l12 12",
    minus: "M5 12h14",
    alert: "M12 9v4M12 17h.01M10.3 3.9 1.8 18a2 2 0 0 0 1.7 3h17a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0z",
    octagon: "M7.9 2h8.2L22 7.9v8.2L16.1 22H7.9L2 16.1V7.9zM15 9l-6 6M9 9l6 6",
    circleAlert: "M12 22a10 10 0 1 0 0-20 10 10 0 0 0 0 20zM12 8v4M12 16h.01",
    info: "M12 22a10 10 0 1 0 0-20 10 10 0 0 0 0 20zM12 16v-4M12 8h.01",
    dot: "M12 22a10 10 0 1 0 0-20 10 10 0 0 0 0 20zM12 12h.01",
    checkCircle: "M12 22a10 10 0 1 0 0-20 10 10 0 0 0 0 20zM8 12l3 3 5-6",
    xCircle: "M12 22a10 10 0 1 0 0-20 10 10 0 0 0 0 20zM15 9l-6 6M9 9l6 6",
    minusCircle: "M12 22a10 10 0 1 0 0-20 10 10 0 0 0 0 20zM8 12h8",
    shield: "M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z",
    shieldCheck: "M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10zM9 12l2 2 4-4",
    branch: "M6 3v12M18 9a3 3 0 1 0 0-6 3 3 0 0 0 0 6zM6 21a3 3 0 1 0 0-6 3 3 0 0 0 0 6zM18 9a9 9 0 0 1-9 9",
    pr: "M18 15V8a2 2 0 0 0-2-2h-4M15 3l-3 3 3 3M6 9v12M6 9a3 3 0 1 0 0-6 3 3 0 0 0 0 6zM18 21a3 3 0 1 0 0-6 3 3 0 0 0 0 6z",
    push: "M12 19V5M5 12l7-7 7 7",
    key: "M15.5 7.5 19 4m2-2-2 2 3 3-3.5 3.5-3-3M11.4 11.6a5.5 5.5 0 1 1-7.8 7.8 5.5 5.5 0 0 1 7.8-7.8z",
    lock: "M5 11h14v10H5zM8 11V7a4 4 0 0 1 8 0v4",
    clock: "M12 22a10 10 0 1 0 0-20 10 10 0 0 0 0 20zM12 6v6l4 2",
    user: "M20 21a8 8 0 0 0-16 0M12 13a5 5 0 1 0 0-10 5 5 0 0 0 0 10z",
    search: "M11 19a8 8 0 1 0 0-16 8 8 0 0 0 0 16zM21 21l-4.3-4.3",
    download: "M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4M7 10l5 5 5-5M12 15V3",
    refresh: "M21 12a9 9 0 0 1-15.5 6.3L3 16M3 12a9 9 0 0 1 15.5-6.3L21 8M21 3v5h-5M3 21v-5h5",
    sun: "M12 17a5 5 0 1 0 0-10 5 5 0 0 0 0 10zM12 1v2M12 21v2M4.2 4.2l1.4 1.4M18.4 18.4l1.4 1.4M1 12h2M21 12h2M4.2 19.8l1.4-1.4M18.4 5.6l1.4-1.4",
    moon: "M21 12.8A9 9 0 1 1 11.2 3a7 7 0 0 0 9.8 9.8z",
    trash: "M3 6h18M8 6V4h8v2M19 6l-1 14H6L5 6",
    arrowRight: "M5 12h14M13 5l7 7-7 7",
    chevRight: "M9 18l6-6-6-6",
    policy: "M9 2h6v4H9zM9 4H6a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V6a2 2 0 0 0-2-2h-3M9 14l2 2 4-4",
    target: "M12 22a10 10 0 1 0 0-20 10 10 0 0 0 0 20zM12 18a6 6 0 1 0 0-12 6 6 0 0 0 0 12zM12 14a2 2 0 1 0 0-4 2 2 0 0 0 0 4z",
    commit: "M12 15a3 3 0 1 0 0-6 3 3 0 0 0 0 6zM3 12h6M15 12h6",
    external: "M15 3h6v6M10 14 21 3M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6",
    table: "M3 3h18v18H3zM3 9h18M3 15h18M9 3v18",
    chart: "M3 3v18h18M7 16l4-4 3 3 5-6",
    pkg: "M21 8l-9-5-9 5 9 5 9-5zM3 8v8l9 5 9-5V8M12 13v8",
    file: "M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8zM14 2v6h6",
    git: "M6 3v12M6 21a3 3 0 1 0 0-6 3 3 0 0 0 0 6zM18 9a3 3 0 1 0 0-6 3 3 0 0 0 0 6zM18 9c0 6-12 3-12 9",
    eye: "M2 12s3.6-7 10-7 10 7 10 7-3.6 7-10 7S2 12 2 12zM12 15a3 3 0 1 0 0-6 3 3 0 0 0 0 6z",
    chevDown: "M6 9l6 6 6-6",
    layers: "M12 2 2 7l10 5 10-5-10-5zM2 17l10 5 10-5M2 12l10 5 10-5",
    calendar: "M8 2v4M16 2v4M3 10h18M5 4h14a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V6a2 2 0 0 1 2-2z",
    folder: "M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v9a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z",
    note: "M4 4h16v12H9l-5 4z",
    building: "M3 21h18M5 21V7l7-4 7 4v14M9 9h1M14 9h1M9 13h1M14 13h1M9 17h1M14 17h1",
    grid: "M3 3h7v7H3zM14 3h7v7h-7zM14 14h7v7h-7zM3 14h7v7H3z",
  };
  function icon(name, cls) {
    const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
    svg.setAttribute("viewBox", "0 0 24 24");
    svg.setAttribute("class", "icon" + (cls ? " " + cls : ""));
    svg.setAttribute("aria-hidden", "true");
    const p = document.createElementNS("http://www.w3.org/2000/svg", "path");
    p.setAttribute("d", ICONS[name] || ICONS.dot);
    svg.append(p);
    return svg;
  }

  const SEVS = ["critical", "high", "medium", "low", "info"];
  const SEV_LABEL = { critical: "Critical", high: "High", medium: "Medium", low: "Low", info: "Info" };
  const SEV_ICON = { critical: "octagon", high: "alert", medium: "circleAlert", low: "info", info: "dot" };
  const STATUS = {
    fail: { label: "FAIL", icon: "xCircle" }, warn: { label: "WARN", icon: "alert" },
    pass: { label: "PASS", icon: "checkCircle" }, na: { label: "N/A", icon: "minusCircle" },
  };
  const sevColor = (s) => C.cssVar("--sev-" + s);
  const sevBadge = (s) => h("span", { class: "sev " + s }, icon(SEV_ICON[s]), SEV_LABEL[s]);
  const statusBadge = (s) => h("span", { class: "status " + s }, icon(STATUS[s].icon), STATUS[s].label);
  const nf = new Intl.NumberFormat();
  const n = (v) => (v === null || v === undefined ? "—" : nf.format(v));
  function fmtBytes(b) {
    if (!b) return null;
    const u = ["B", "KB", "MB", "GB", "TB"];
    let i = 0;
    while (b >= 1024 && i < u.length - 1) { b /= 1024; i += 1; }
    return (i ? b.toFixed(b < 10 ? 1 : 0) : String(b)) + " " + u[i];
  }

  function fmtDate(iso) {
    if (!iso) return "—";
    const d = new Date(iso);
    return d.toLocaleString(undefined, { year: "numeric", month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" });
  }
  function rel(iso) {
    if (!iso) return "—";
    const diff = (Date.now() - new Date(iso).getTime()) / 1000;
    const abs = Math.abs(diff);
    const fut = diff < 0;
    let out;
    if (abs < 60) out = "just now";
    else if (abs < 3600) out = Math.round(abs / 60) + " min";
    else if (abs < 86400) out = Math.round(abs / 3600) + " h";
    else if (abs < 86400 * 45) out = Math.round(abs / 86400) + " d";
    else return new Date(iso).toLocaleDateString(undefined, { year: "numeric", month: "short", day: "numeric" });
    return out === "just now" ? out : fut ? "in " + out : out + " ago";
  }
  const when = (iso) => h("span", { title: fmtDate(iso), class: "nowrap" }, rel(iso));

  async function api(path, opts) {
    const headers = Object.assign({ "Content-Type": "application/json" }, (opts && opts.headers) || {});
    const token = await azureAccessToken();
    if (token) headers["X-Azure-DevOps-Token"] = token;
    if (state.githubToken) headers["X-GitHub-Token"] = state.githubToken;
    const res = await fetch(path, Object.assign({}, opts || {}, { headers }));
    let body = null;
    try { body = await res.json(); } catch (_) { /* empty */ }
    if (!res.ok) throw new Error((body && body.detail && (typeof body.detail === "string" ? body.detail : JSON.stringify(body.detail))) || "Request failed (" + res.status + ")");
    return body;
  }

  function base64Url(bytes) {
    let binary = "";
    bytes.forEach((value) => { binary += String.fromCharCode(value); });
    return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }

  async function getAzureAuthConfig() {
    const response = await fetch("/api/auth/config");
    if (!response.ok) throw new Error("Unable to load Microsoft sign-in configuration.");
    const config = await response.json();
    if (!config.configured) throw new Error("Set DDF_AZURE_CLIENT_ID to enable Microsoft sign-in.");
    return config;
  }

  async function requestAzureToken(tenant, fields) {
    const response = await fetch(`https://login.microsoftonline.com/${encodeURIComponent(tenant)}/oauth2/v2.0/token`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams(fields),
    });
    let result = null;
    try { result = await response.json(); } catch (_) { /* invalid response */ }
    if (!response.ok || !result || typeof result.access_token !== "string" || !result.access_token) {
      throw new Error("Microsoft sign-in failed (HTTP " + response.status + ").");
    }
    const lifetime = Number(result.expires_in);
    if (!Number.isFinite(lifetime) || lifetime <= 0) throw new Error("Microsoft sign-in returned an invalid token lifetime.");
    state.azureToken = result.access_token;
    state.azureRefreshToken = result.refresh_token || state.azureRefreshToken;
    state.azureExpiresAt = Date.now() + lifetime * 1000;
  }

  async function azureAccessToken() {
    if (!state.azureToken) return null;
    if (Date.now() < state.azureExpiresAt - 60000) return state.azureToken;
    if (!state.azureRefreshToken) {
      clearAzureAuth();
      return null;
    }
    if (!state.azureRefreshPromise) {
      state.azureRefreshPromise = (async () => {
        try {
          const config = await getAzureAuthConfig();
          await requestAzureToken(config.tenant_id, {
            client_id: config.client_id,
            grant_type: "refresh_token",
            refresh_token: state.azureRefreshToken,
            scope: config.scope + " offline_access",
          });
          return state.azureToken;
        } catch (_) {
          clearAzureAuth();
          toast("Microsoft sign-in expired. Sign in again to access private repositories.");
          return null;
        } finally {
          state.azureRefreshPromise = null;
        }
      })();
    }
    return state.azureRefreshPromise;
  }

  function clearAzureAuth() {
    state.azureToken = null;
    state.azureRefreshToken = null;
    state.azureExpiresAt = 0;
    if (state.meta) {
      state.meta.azure_authenticated = false;
      renderTopbar();
    }
  }

  async function beginAzureSignIn() {
    const config = await getAzureAuthConfig();
    const verifier = base64Url(crypto.getRandomValues(new Uint8Array(32)));
    const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier));
    const challenge = base64Url(new Uint8Array(digest));
    const authState = base64Url(crypto.getRandomValues(new Uint8Array(32)));
    sessionStorage.setItem("ddf-oauth-transaction", JSON.stringify({
      state: authState, verifier, clientId: config.client_id, tenantId: config.tenant_id,
      redirectUri: config.redirect_uri, scope: config.scope,
    }));
    const authorize = new URL(`https://login.microsoftonline.com/${encodeURIComponent(config.tenant_id)}/oauth2/v2.0/authorize`);
    authorize.search = new URLSearchParams({
      client_id: config.client_id,
      response_type: "code",
      redirect_uri: config.redirect_uri,
      response_mode: "query",
      scope: config.scope + " offline_access",
      state: authState,
      code_challenge: challenge,
      code_challenge_method: "S256",
    });
    location.assign(authorize);
  }

  async function finishAzureSignIn() {
    const params = new URLSearchParams(location.search);
    const code = params.get("code");
    const oauthError = params.get("error");
    if (!code && !oauthError) return;
    history.replaceState(null, "", location.pathname + location.hash);
    let transaction = null;
    try {
      transaction = JSON.parse(sessionStorage.getItem("ddf-oauth-transaction") || "null");
      sessionStorage.removeItem("ddf-oauth-transaction");
    } catch (_) { /* no stored PKCE transaction */ }
    if (oauthError || !code || !transaction || params.get("state") !== transaction.state) {
      throw new Error("Microsoft sign-in was cancelled or its state could not be verified.");
    }
    await requestAzureToken(transaction.tenantId, {
      client_id: transaction.clientId,
      grant_type: "authorization_code",
      code,
      redirect_uri: transaction.redirectUri,
      code_verifier: transaction.verifier,
      scope: transaction.scope + " offline_access",
    });
  }

  // ------------------------------------------------------------------ GitHub sign-in (OAuth device flow)
  // The server asks GitHub for a code; the user enters it at github.com/login/device; the server polls GitHub and
  // hands the token to this tab, which keeps it in memory and sends it with its own requests (like Microsoft sign-in).
  function clearGitHubAuth() {
    state.githubToken = null;
    state.githubLogin = null;
  }

  async function beginGitHubSignIn() {
    let flow;
    try { flow = await api("/api/github/device", { method: "POST" }); } catch (ex) { toast(ex.message, 7000); return; }
    const drawer = document.getElementById("drawer");
    let stopped = false;
    const status = h("div", { class: "muted", role: "status" }, h("span", { class: "spinner", "aria-hidden": "true" }), " Waiting for you to approve the sign-in on GitHub…");
    const copy = h("button", { type: "button", class: "btn sm", onclick: async () => {
      try { await navigator.clipboard.writeText(flow.user_code); toast("Code copied."); } catch (_) { toast("Select the code and copy it."); }
    } }, "Copy code");
    const stop = () => { stopped = true; closeDrawer(false); };
    openDrawer(
      h("div", { class: "drawer-head" },
        h("div", { style: { flex: 1 } }, h("h3", {}, "Sign in with GitHub")),
        h("button", { class: "btn ghost icon-only", "aria-label": "Close", onclick: stop }, icon("x"))),
      h("div", { class: "drawer-body" },
        h("p", {}, "1. Open GitHub's device sign-in page:"),
        h("p", {}, h("a", { class: "btn primary", href: flow.verification_uri, target: "_blank", rel: "noopener noreferrer" },
          "Open ", flow.verification_uri.replace(/^https:\/\//, ""), " ", icon("external"))),
        h("p", {}, "2. Enter this code and approve the sign-in. Organizations with SAML single sign-on ask you to authorize it for them too."),
        h("div", { class: "device-code" }, h("span", { class: "mono" }, flow.user_code), copy),
        status,
        h("p", { class: "faint" }, "The token stays in this browser tab's memory and goes only to this DDF-Paw server, which uses it to read GitHub (read-only). Reloading the page signs you out."),
      ),
    );
    const deadline = Date.now() + flow.expires_in * 1000;
    let wait = (flow.interval || 5) * 1000;
    while (Date.now() < deadline) {
      await new Promise((resolve) => setTimeout(resolve, wait));
      if (stopped || !drawer.classList.contains("open")) return;
      let res;
      try { res = await api("/api/github/device/" + encodeURIComponent(flow.handle), { method: "POST" }); }
      catch (ex) { put(status, icon("alert"), " ", ex.message); return; }
      if (res.status === "done") {
        state.githubToken = res.access_token;
        state.githubLogin = res.login || null;
        closeDrawer(false);
        toast("Signed in to GitHub" + (res.login ? " as " + res.login : "") + ".");
        await reloadMeta();
        return;
      }
      if (res.status === "pending") { wait = Math.max(5, res.interval || 5) * 1000; continue; }
      put(status, icon("alert"), " ", res.detail || "GitHub sign-in failed.");
      return;
    }
    put(status, icon("alert"), " The code expired. Close this panel and sign in again.");
  }

  let toastTimer = null;
  function toast(msg, ms) {
    const t = document.getElementById("toast");
    t.textContent = msg;
    t.hidden = false;
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => { t.hidden = true; }, ms || 2600);
  }

  // Sign-in state changed (sign-out, `az login` done): refresh the top bar and the home screen.
  async function reloadMeta() {
    try { state.meta = await api("/api/meta"); } catch (_) { /* keep the old state */ }
    renderTopbar();
    if (!state.scanId && !state.batchId) { state.browse = null; state.ghBrowse = null; rerender(); }
  }

  // ================================================================== theme & top bar
  function applyTheme(theme) {
    document.documentElement.setAttribute("data-theme", theme);
    try { localStorage.setItem("ddf-theme", theme); } catch (_) { /* ignore */ }
  }
  applyTheme((() => {
    const q = new URLSearchParams(location.search).get("theme");
    if (q === "light" || q === "dark") return q;
    try { return localStorage.getItem("ddf-theme") || "dark"; } catch (_) { return "dark"; }
  })());

  // The platform whose connection the top bar shows: the open report's, else the one chosen on the home screen.
  function homePlatform() {
    if (!state.platform) {
      let saved = null;
      try { saved = localStorage.getItem("ddf-platform"); } catch (_) { /* ignore */ }
      state.platform = saved === "github" ? "github" : "azure";
    }
    return state.platform;
  }
  function reportPlatform(r) {
    if (r.platform === "github" || r.platform === "azure") return r.platform;
    return r.repo && (r.repo.provider === "github" || r.repo.provider === "azure") ? r.repo.provider : homePlatform();
  }
  const isGitHubUrl = (u) => /^https:\/\/github\.com\//i.test(u || "");
  function currentPlatform() {
    if (state.report) return reportPlatform(state.report);
    if (state.breport) return (state.breport.repos || []).some((x) => isGitHubUrl(x.url)) ? "github" : "azure";
    if (state.scan) return isGitHubUrl(state.scan.url) ? "github" : homePlatform();
    return homePlatform();
  }

  function azureConnection(m) {
    const auth = m.azure_authenticated;
    const cli = m.azure_cli || {};
    const viaCli = cli.enabled && cli.in_use;  // no browser sign-in: the server uses `az login`
    const howTo = "Not connected to Azure DevOps, so only public projects are visible. Run `az login`, then restart DDF-Paw with: uv run ddf-paw serve --azure-cli";
    return [
      viaCli
        ? h("span", { class: "pill", title: cli.signed_in ? "Azure DevOps requests use your Azure CLI sign-in (az login)" : cli.error },
          h("span", { class: "dot " + (cli.signed_in ? "on" : "off") }), cli.signed_in ? "Azure DevOps · " + (cli.account || "Azure CLI") : "Azure CLI not signed in")
        : h("span", { class: "pill", title: auth ? "Signed in with Microsoft Entra ID" : m.azure_sso_configured ? "Microsoft Entra sign-in is required for private repositories" : howTo },
          h("span", { class: "dot " + (auth ? "on" : "off") }), auth ? "Microsoft signed in" : m.azure_sso_configured ? "Microsoft not signed in" : "Azure DevOps not connected"),
      m.azure_sso_configured
        ? auth && !viaCli
          ? h("button", { class: "btn ghost sm", onclick: () => { clearAzureAuth(); reloadMeta(); toast("Signed out."); } }, "Sign out")
          : h("button", { class: "btn primary sm", onclick: async () => {
            try { await beginAzureSignIn(); } catch (error) { toast(error.message); }
          } }, "Sign in")
        : cli.enabled
          ? (cli.signed_in ? null : h("button", { class: "btn primary sm", title: cli.error, onclick: async () => {
            await reloadMeta();
            toast(state.meta && state.meta.azure_cli && state.meta.azure_cli.signed_in ? "Connected with your Azure CLI sign-in." : "Still not signed in: run az login in a terminal.");
          } }, "Check again"))
          : h("button", { class: "btn ghost sm", title: howTo, onclick: () => toast(howTo, 9000) }, "How to connect"),
    ];
  }

  function githubConnection(m) {
    const g = m.github || {};
    const cli = g.cli || {};
    const browser = !!state.githubToken;
    const viaCli = cli.enabled && !browser;  // no browser sign-in: the server uses `gh auth login`
    const howTo = "Not connected to GitHub: only public repositories can be scanned, without pull request data. Run `gh auth login`, then restart DDF-Paw with: uv run ddf-paw serve --github-cli";
    const pill = viaCli
      ? h("span", { class: "pill", title: cli.signed_in ? "GitHub requests use your GitHub CLI sign-in (gh auth login)" : cli.error },
        h("span", { class: "dot " + (cli.signed_in ? "on" : "off") }), cli.signed_in ? "GitHub · " + (cli.account || "GitHub CLI") : "GitHub CLI not signed in")
      : h("span", { class: "pill", title: browser ? "Signed in with GitHub" : g.sso_configured ? "Sign in with GitHub to read private repositories and pull requests" : howTo },
        h("span", { class: "dot " + (browser ? "on" : "off") }), browser ? "GitHub · " + (state.githubLogin || "signed in") : g.sso_configured ? "GitHub not signed in" : "GitHub not connected");
    let btn = null;
    if (g.sso_configured) {
      btn = browser
        ? h("button", { class: "btn ghost sm", onclick: () => { clearGitHubAuth(); reloadMeta(); toast("Signed out of GitHub."); } }, "Sign out")
        : h("button", { class: "btn primary sm", onclick: () => beginGitHubSignIn() }, "Sign in with GitHub");
    } else if (cli.enabled) {
      btn = cli.signed_in ? null : h("button", { class: "btn primary sm", title: cli.error, onclick: async () => {
        await reloadMeta();
        const ok = state.meta && state.meta.github && state.meta.github.cli && state.meta.github.cli.signed_in;
        toast(ok ? "Connected with your GitHub CLI sign-in." : "Still not signed in: run gh auth login in a terminal.");
      } }, "Check again");
    } else {
      btn = h("button", { class: "btn ghost sm", title: howTo, onclick: () => toast(howTo, 9000) }, "How to connect");
    }
    return [pill, btn];
  }

  function renderTopbar() {
    const right = document.getElementById("topbar-right");
    const m = state.meta || {};
    const dark = document.documentElement.getAttribute("data-theme") === "dark";
    put(right,
      h("span", { class: "pill", title: "Analysis runs on this server. Microsoft Entra ID and GitHub are contacted only to sign in and to read repository data." }, icon("lock"), "Local analysis · no AI calls"),
      currentPlatform() === "github" ? githubConnection(m) : azureConnection(m),
      h("button", {
        class: "btn ghost icon-only", "aria-label": dark ? "Switch to light theme" : "Switch to dark theme", title: "Toggle theme",
        onclick: () => { applyTheme(dark ? "light" : "dark"); renderTopbar(); rerender(); },
      }, icon(dark ? "sun" : "moon")),
      state.scanId || state.batchId ? h("a", { class: "btn primary sm", href: "#/" }, icon("search"), "New scan") : null,
    );
  }

  // ================================================================== routing
  function stopPoll() { if (state.poll) { clearTimeout(state.poll); state.poll = null; } }
  function route() {
    stopPoll();
    closeDrawer(false);
    const m = location.hash.match(/^#\/scan\/([a-f0-9]{6,32})(?:\/(\w+))?/);
    const b = location.hash.match(/^#\/batch\/([a-f0-9]{6,32})(?:\/(\w+))?/);
    if (m) {
      state.batchId = null; state.breport = null;
      state.scanId = m[1];
      if (m[2]) state.tab = m[2];
      loadScan(m[1], true);
    } else if (b) {
      state.scanId = null; state.scan = null; state.report = null;
      if (state.batchId !== b[1]) { state.bf = {}; state.bpartial = false; }
      state.batchId = b[1];
      state.breport = null;
      if (b[2]) state.btab = b[2];
      put(app, h("div", { class: "card progress-card" }, h("div", { class: "muted" }, "Loading consolidated report…")));
      loadBatch(b[1]);
    } else {
      state.scanId = null; state.scan = null; state.report = null;
      state.batchId = null; state.breport = null;
      renderHome();
    }
    renderTopbar();
  }
  function rerender() {
    if (state.report) renderReport();
    else if (state.breport && state.batchId) renderBatch();
    else if (!state.scanId && !state.batchId) renderHome();
  }

  // ================================================================== home
  const EXAMPLES = {
    azure: [
      "https://dev.azure.com/{org}/{project}/_git/{repo}",
      "https://{org}.visualstudio.com/{project}/_git/{repo}",
      "https://{server}/{collection}/{project}/_git/{repo}",
    ],
    github: ["https://github.com/{owner}/{repo}"],
  };
  const PLATFORMS = {
    azure: { label: "Azure DevOps", sub: "Azure Repos · dev.azure.com and Azure DevOps Server", icon: "building" },
    github: { label: "GitHub", sub: "github.com · including Enterprise Cloud organizations", icon: "git" },
  };

  // Home-screen platform picker: which system to browse and connect to. Any URL can still be pasted.
  function platformPicker() {
    const current = homePlatform();
    const dd = dropdown({
      label: "Platform", icon: PLATFORMS[current].icon,
      options: () => Object.entries(PLATFORMS).map(([value, p]) => ({ value, label: p.label, sub: p.sub })),
      isSelected: (v) => homePlatform() === v,
      onToggle: (v) => {
        if (v === state.platform) return;
        state.platform = v;
        try { localStorage.setItem("ddf-platform", v); } catch (_) { /* ignore */ }
        renderTopbar();
        renderHome();
      },
      summary: () => ({ text: PLATFORMS[homePlatform()].label }),
    });
    return h("div", { class: "platform-pick" }, dd.root);
  }

  function renderHome() {
    document.title = "DDF-Paw · Sniffing out anomalies in your data";
    const gh = homePlatform() === "github";
    const m = state.meta || {};
    const browseOk = gh ? !!(m.github && m.github.browse && m.github.browse.enabled) : !!(m.azure_browse && m.azure_browse.enabled);
    const modes = [
      browseOk ? ["browse", gh ? "Browse GitHub" : "Browse Azure DevOps", gh ? "git" : "building"] : null,
      ["url", "Paste a repository URL", "git"],
      ["local", "Local folder", "folder"],
    ].filter(Boolean);
    const known = (key) => modes.some(([k]) => k === key);
    if (!state.homeMode) {
      let saved = null;
      try { saved = localStorage.getItem("ddf-mode"); } catch (_) { /* ignore */ }
      state.homeMode = known(saved) ? saved : modes[0][0];
    }
    if (!known(state.homeMode)) state.homeMode = modes[0][0];
    const mode = state.homeMode;

    const tabs = h("div", { class: "mode-tabs", role: "tablist", "aria-label": "What to scan" },
      modes.map(([key, label, ic]) => h("button", {
        type: "button", role: "tab", "aria-selected": String(mode === key),
        onclick: () => { if (state.homeMode === key) return; state.homeMode = key; try { localStorage.setItem("ddf-mode", key); } catch (_) { /* ignore */ } renderHome(); },
      }, icon(ic), label)));
    const checks = state.meta ? state.meta.checks : "40+";
    const ledes = gh ? {
      browse: `Pick repositories straight from your GitHub organizations or account. DDF-Paw mirrors every branch, replays the activity log and every pull request with its reviews and comments, runs ${checks} validations including the WFX Loot threat pack, and consolidates the results — entirely on this server.`,
      url: `Paste a GitHub repository URL. DDF-Paw mirrors every branch, replays the activity log and pull requests, and runs ${checks} validations including the WFX Loot threat pack — entirely on this server.`,
    } : {
      browse: `Pick repositories straight from your Azure DevOps organization. DDF-Paw mirrors every branch, replays the push log and pull requests, runs ${checks} validations including the WFX Loot threat pack, and consolidates the results — entirely on this server.`,
      url: `Paste a repository URL. DDF-Paw mirrors every branch, replays the push log and pull requests, and runs ${checks} validations including the WFX Loot threat pack — entirely on this server.`,
    };
    Object.assign(ledes, {
      local: "Enter the location of a folder on the machine running DDF-Paw. A git repository is scanned with every branch and its history; any other folder as a snapshot of its current files. The folder is only read, never changed.",
    });
    const panels = { browse: gh ? githubBrowsePanel : browsePanel, url: urlPanel, local: localPanel };

    const caps = [
      ["branch", "Branch forensics", "Every branch tracked — feature, release, user. Deleted branches, force pushes, look-alike names, stale and unreviewed work."],
      ["pr", "Pull request governance", "Every PR replayed: self-approvals, zero-approval merges, policy bypasses, rejections overridden, rubber stamps."],
      ["push", "Push integrity", "Direct commits to the default branch, history rewrites, tag tampering and the full push log."],
      ["key", "Secrets across history", "Every file version on every branch — including deleted files — scanned for keys, tokens and passwords."],
      ["layers", "Consolidated reports", "Scan many repositories at once and review checks, anomalies, threats and reviewer notes across all of them."],
      ["target", "Threat pack · WFX Loot", "Credential harvesting and exfiltration, plus the “wfx” CI secret-stealer campaign IOCs: payloads, C2, Telegram, poisoned pipelines."],
    ];
    const batches = h("div", { class: "recent card", hidden: true }, h("div", { class: "card-head" }, h("div", {}, h("h2", { class: "card-title" }, "Consolidated reports"), h("p", { class: "card-sub" }, "Multi-repository scans"))), h("div", { class: "card-body" }));
    const recent = h("div", { class: "recent card" }, h("div", { class: "card-head" }, h("div", {}, h("h2", { class: "card-title" }, "Recent scans"), h("p", { class: "card-sub" }, "Single repositories · stored locally on this server"))), h("div", { class: "card-body" }, h("div", { class: "empty" }, "Loading…")));

    put(app,
      h("section", { class: "hero" },
        mascot(),
        h("h1", { class: "hero-title" }, "DDF-Paw"),
        h("p", { class: "tagline" }, "Sniffing out anomalies in your data"),
        h("p", { class: "lede" }, ledes[mode]),
        platformPicker(),
        tabs,
        scanModeBar(),
        panels[mode](),
      ),
      h("section", { class: "caps" }, caps.map(([ic, title, text], i) => h("div", { class: "cap card" + (i === 5 ? " threat" : "") }, h("div", { class: "cap-icon" }, icon(ic)), h("div", {}, h("h3", {}, title), h("p", {}, text))))),
      batches,
      recent,
    );
    if (mode === "url" || mode === "local") { const inp = app.querySelector(".scan-input:not([disabled])"); if (inp) inp.focus(); }
    loadBatches(batches);
    loadRecent(recent.querySelector(".card-body"));
  }

  // Home-screen mascot, cloned from the inline-SVG <template> in index.html. The entrance animation
  // plays once per page load; later re-renders (e.g. switching tabs) show it already in place.
  function mascot() {
    const tpl = document.getElementById("mascot-tpl");
    if (!tpl || !tpl.content || !tpl.content.firstElementChild) return null;
    const svg = tpl.content.firstElementChild.cloneNode(true);
    if (state.mascotShown) svg.classList.add("m-seen");
    state.mascotShown = true;
    return h("div", { class: "hero-art" }, svg);
  }

  function urlPanel() {
    const gh = homePlatform() === "github";
    const input = h("input", {
      class: "scan-input", type: "url", name: "url", required: true, autocomplete: "off", spellcheck: "false",
      placeholder: gh ? "https://github.com/owner/repository" : "https://dev.azure.com/org/project/_git/repository", "aria-label": "Repository URL",
    });
    const err = h("div", { class: "form-error", role: "alert", hidden: true });
    const btn = h("button", { class: "btn primary", type: "submit" }, icon("shieldCheck"), "Scan repository");
    const form = h("form", {
      class: "scan-form card", novalidate: true,
      onsubmit: async (e) => {
        e.preventDefault();
        err.hidden = true;
        const url = input.value.trim();
        if (!url) { put(err, icon("alert"), "Enter a repository URL."); err.hidden = false; input.focus(); return; }
        btn.disabled = true;
        put(btn, icon("refresh"), "Starting…");
        try {
          const res = await api("/api/scans", { method: "POST", body: JSON.stringify({ url, ...scanBody() }) });
          if (res.warning) toast(res.warning);
          state.tab = "overview";
          location.hash = "#/scan/" + res.id;
        } catch (ex) {
          put(err, icon("alert"), ex.message);
          err.hidden = false;
          btn.disabled = false;
          put(btn, icon("shieldCheck"), "Scan repository");
        }
      },
    }, h("div", { class: "scan-row" }, h("label", { class: "scan-input-wrap" }, icon("git"), input), btn));
    return [form, err,
      h("div", { class: "form-hint" }, "Formats:", EXAMPLES[gh ? "github" : "azure"].map((ex) => h("button", { type: "button", class: "chip-btn", onclick: () => { input.value = ex; input.focus(); } }, ex)))];
  }

  // ------------------------------------------------------------------ scan mode: deep scan or date range
  // Deep scan: the whole history. Date range: only activity from the start date onwards (faster).
  const ymd = (d) => `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}-${String(d.getDate()).padStart(2, "0")}`;
  const todayStr = () => ymd(new Date());

  // "2026-11-01" -> "2026-11-01T00:00:00+05:30": the start (or end) of that day in the browser's time zone.
  function localIso(day, endOfDay) {
    const [y, m, d] = day.split("-").map(Number);
    const at = endOfDay ? new Date(y, m - 1, d, 23, 59, 59, 999) : new Date(y, m - 1, d);
    const off = -at.getTimezoneOffset();
    const pad = (v) => String(Math.floor(Math.abs(v))).padStart(2, "0");
    return `${day}T${endOfDay ? "23:59:59.999" : "00:00:00"}${off >= 0 ? "+" : "-"}${pad(off / 60)}:${pad(off % 60)}`;
  }

  function scanOpts() {
    if (!state.scanOpts) {
      let saved = null;
      try { saved = JSON.parse(localStorage.getItem("ddf-depth") || "null"); } catch (_) { /* ignore */ }
      const monthAgo = new Date();
      monthAgo.setDate(monthAgo.getDate() - 30);
      const from = saved && /^\d{4}-\d{2}-\d{2}$/.test(saved.from || "") ? saved.from : ymd(monthAgo);
      state.scanOpts = { mode: saved && saved.mode === "range" ? "range" : "deep", from, to: "" };
    }
    return state.scanOpts;
  }
  function saveScanOpts() {
    const o = scanOpts();
    try { localStorage.setItem("ddf-depth", JSON.stringify({ mode: o.mode, from: o.from })); } catch (_) { /* ignore */ }
  }

  // Request fields for the chosen mode. Throws a message for the form when the range is incomplete.
  function scanBody() {
    const o = scanOpts();
    if (o.mode !== "range") return {};
    const today = todayStr();
    if (!o.from) throw new Error("Choose the start date of the date range.");
    if (o.from > today) throw new Error("The start date is in the future.");
    const to = o.to && o.to < today ? o.to : "";  // empty: till now
    if (to && to < o.from) throw new Error("The end date is before the start date.");
    return to ? { since: localIso(o.from), until: localIso(to, true) } : { since: localIso(o.from) };
  }

  // The same mode again, for Re-scan: a range that ran "till date" moves its end to now.
  function scanBodyFrom(scan) {
    if (!scan || scan.mode !== "range" || !scan.since) return {};
    return scan.until_now || !scan.until ? { since: scan.since } : { since: scan.since, until: scan.until };
  }

  const fmtDay = (iso) => new Date(iso).toLocaleDateString(undefined, { day: "numeric", month: "short", year: "numeric" });
  function scanModeTag(scan) {
    if (!scan || scan.mode !== "range") return h("span", { class: "tag", title: "Whole history: every branch, commit and file version" }, icon("layers"), "Deep scan");
    return h("span", { class: "tag", title: "Only activity in this date range was analysed" }, icon("calendar"),
      `Date range · ${fmtDay(scan.since)} – ${scan.until_now ? "till date" : fmtDay(scan.until)}`);
  }

  function scanModeBar() {
    const o = scanOpts();
    const bar = h("div", { class: "scan-mode" });
    const paint = () => {
      const today = todayStr();
      const seg = h("div", { class: "seg", role: "radiogroup", "aria-label": "Scan depth" },
        [["deep", "Deep scan", "layers"], ["range", "Date range", "calendar"]].map(([key, label, ic]) => h("button", {
          type: "button", role: "radio", "aria-checked": String(o.mode === key),
          onclick: () => { if (o.mode === key) return; o.mode = key; saveScanOpts(); paint(); },
        }, icon(ic), label)));
      const dates = o.mode === "range" ? h("div", { class: "dates" },
        h("label", {}, "From", h("input", {
          type: "date", value: o.from, max: today, required: true, "aria-label": "Start date",
          onchange: (e) => { o.from = e.target.value; saveScanOpts(); paint(); },
        })),
        h("label", {}, "To", h("input", {
          type: "date", value: o.to || today, min: o.from || null, max: today, "aria-label": "End date (today: till date)",
          onchange: (e) => { o.to = e.target.value && e.target.value < todayStr() ? e.target.value : ""; paint(); },
        })),
        !o.to ? h("span", { class: "faint" }, "till date") : h("button", { type: "button", class: "link-btn", onclick: () => { o.to = ""; paint(); } }, "Till date"),
      ) : null;
      const hint = o.mode === "range"
        ? "Faster: only activity from the start date onwards is analysed: commits, the files they changed, pull requests, pushes and audit events. Policies and branches are still checked as they are now."
        : "Most thorough: every branch, every commit and every file version ever committed, plus all pull requests and pushes.";
      put(bar, h("div", { class: "scan-mode-row" }, seg, dates), h("div", { class: "scan-mode-hint" }, hint));
    };
    paint();
    return bar;
  }

  // A folder on the machine running DDF-Paw (server setting DDF_ALLOW_LOCAL / `serve --allow-local`).
  const LOCAL_RECENT = "ddf-local-recent";
  function recentFolders() {
    try { const v = JSON.parse(localStorage.getItem(LOCAL_RECENT) || "[]"); return Array.isArray(v) ? v.filter((x) => typeof x === "string").slice(0, 6) : []; } catch (_) { return []; }
  }
  function rememberFolder(path) {
    const list = [path, ...recentFolders().filter((p) => p !== path)].slice(0, 6);
    try { localStorage.setItem(LOCAL_RECENT, JSON.stringify(list)); } catch (_) { /* ignore */ }
  }

  async function scanFolder(path) {
    const res = await api("/api/scans", { method: "POST", body: JSON.stringify({ path, ...scanBody() }) });
    rememberFolder(path);
    if (res.warning) toast(res.warning);
    state.tab = "overview";
    location.hash = "#/scan/" + res.id;
  }

  function localPanel() {
    const lf = (state.meta && state.meta.local_folders) || {};
    const on = !!lf.enabled;
    const example = lf.windows ? "C:\\code\\my-repo" : "/home/me/code/my-repo";
    const input = h("input", {
      class: "scan-input", type: "text", name: "path", required: true, autocomplete: "off", spellcheck: "false",
      placeholder: example, "aria-label": "Folder path", disabled: !on,
    });
    const err = h("div", { class: "form-error", role: "alert", hidden: true });
    const btn = h("button", { class: "btn primary", type: "submit", disabled: !on }, icon("shieldCheck"), "Scan folder");
    const form = h("form", {
      class: "scan-form card", novalidate: true,
      onsubmit: async (e) => {
        e.preventDefault();
        if (!on) return;
        err.hidden = true;
        const path = input.value.trim();
        if (!path) { put(err, icon("alert"), "Enter the full path of a folder."); err.hidden = false; input.focus(); return; }
        btn.disabled = true;
        put(btn, icon("refresh"), "Starting…");
        try {
          await scanFolder(path);
        } catch (ex) {
          put(err, icon("alert"), ex.message);
          err.hidden = false;
          btn.disabled = false;
          put(btn, icon("shieldCheck"), "Scan folder");
        }
      },
    }, h("div", { class: "scan-row" }, h("label", { class: "scan-input-wrap" }, icon("folder"), input), btn));
    if (!on) {
      return [form,
        h("div", { class: "local-off" }, icon("info"), h("div", {},
          h("b", {}, "Local folder scanning is turned off on this server."),
          h("p", {}, "It lets anyone who can open this page read folders on the server, so it is opt-in. Restart DDF-Paw with ",
            h("code", {}, "uv run ddf-paw serve --allow-local"), " (or set ", h("code", {}, "DDF_ALLOW_LOCAL=1"),
            "; add ", h("code", {}, "DDF_LOCAL_ROOTS"), " to limit which folders), then reload this page.")))];
    }
    const pick = (p) => { input.value = p; input.focus(); };
    const recent = recentFolders();
    return [form, err,
      lf.roots && lf.roots.length
        ? h("div", { class: "form-hint" }, "Allowed folders:", lf.roots.map((p) => h("button", { type: "button", class: "chip-btn", onclick: () => pick(p) }, p)))
        : null,
      recent.length
        ? h("div", { class: "form-hint" }, "Recent:", recent.map((p) => h("button", { type: "button", class: "chip-btn", title: "Use this folder", onclick: () => pick(p) }, p)))
        : null,
      h("div", { class: "form-hint" }, lf.windows
        ? "Tip: in File Explorer, Shift + right-click the folder → Copy as path, then paste it here."
        : "Tip: run pwd in the folder and paste the result here."),
    ];
  }

  // ------------------------------------------------------------------ dropdown with search and checkboxes
  let openDD = null;
  document.addEventListener("mousedown", (e) => { if (openDD && !openDD.root.contains(e.target)) openDD.close(); });

  /* cfg: label, icon, multi, search, searchPlaceholder, options() -> [{value,label,sub,group,disabled,reason,meta,title}],
     isSelected(v), onToggle(v, on), onSetMany(values, on), onClear(), summary() -> {text, placeholder}, isDisabled(),
     status() -> {loading|error}, note() -> Node, footer() -> Node, countText(), emptyText */
  function dropdown(cfg) {
    const root = h("div", { class: "dd" });
    const trigger = h("button", { type: "button", class: "dd-trigger", "aria-haspopup": "true", "aria-expanded": "false" });
    const panel = h("div", { class: "dd-panel", hidden: true });
    const actions = h("div", { class: "dd-actions" });
    const noteEl = h("div", {});
    const list = h("div", { class: "dd-list", role: cfg.multi ? "group" : "listbox", "aria-label": cfg.label });
    const footEl = h("div", {});
    let query = "";
    const search = cfg.search ? h("input", { type: "search", placeholder: cfg.searchPlaceholder || "Search", "aria-label": "Filter " + cfg.label.toLowerCase() }) : null;
    if (search) search.addEventListener("input", () => { query = search.value.trim().toLowerCase(); paintList(); });

    const self = {
      root,
      open() {
        if (trigger.disabled) return;
        if (openDD && openDD !== self) openDD.close();
        openDD = self;
        panel.hidden = false;
        trigger.setAttribute("aria-expanded", "true");
        root.classList.add("open");
        paintList();
        (search || list.querySelector("input:not([disabled]),button:not([disabled])") || trigger).focus();
      },
      close(refocus) {
        if (openDD === self) openDD = null;
        panel.hidden = true;
        trigger.setAttribute("aria-expanded", "false");
        root.classList.remove("open");
        if (refocus) trigger.focus();
      },
      refresh() { paintTrigger(); if (!panel.hidden) paintList(); },
    };
    trigger.addEventListener("click", () => (panel.hidden ? self.open() : self.close()));
    root.addEventListener("keydown", (e) => {
      if (e.key === "Escape" && !panel.hidden) { e.preventDefault(); e.stopPropagation(); self.close(true); }
      if (e.key === "ArrowDown" && e.target === trigger && panel.hidden) { e.preventDefault(); self.open(); }
    });

    const visible = () => {
      const opts = cfg.options() || [];
      return query ? opts.filter((o) => (o.label + " " + (o.group || "") + " " + (o.sub || "")).toLowerCase().includes(query)) : opts;
    };
    function paintTrigger() {
      const dis = !!(cfg.isDisabled && cfg.isDisabled());
      trigger.disabled = dis;
      root.classList.toggle("disabled", dis);
      const sum = cfg.summary();
      put(trigger, icon(cfg.icon), h("span", { class: "dd-value" + (sum.placeholder ? " placeholder" : "") }, sum.text), icon("chevDown", "dd-chev"));
      trigger.setAttribute("aria-label", `${cfg.label}: ${sum.text}`);
    }
    function option(o) {
      const sel = cfg.isSelected(o.value);
      const body = [
        h("span", { class: "dd-opt-text" }, h("span", { class: "dd-opt-label" }, o.label), o.sub ? h("span", { class: "dd-opt-sub" }, o.sub) : null),
        o.reason ? h("span", { class: "tag" }, o.reason) : o.meta ? h("span", { class: "dd-opt-meta" }, o.meta) : null,
      ];
      if (cfg.multi) {
        const box = h("input", { type: "checkbox", checked: sel, disabled: o.disabled, class: "sr-only" });
        box.dataset.v = o.value;
        box.addEventListener("change", () => {
          cfg.onToggle(o.value, box.checked);
          paintTrigger();
          paintList();
          const again = list.querySelector(`input[data-v="${CSS.escape(o.value)}"]`);
          if (again) again.focus();
        });
        return h("label", { class: "dd-opt" + (o.disabled ? " disabled" : "") + (sel ? " selected" : ""), title: o.title || null },
          box, h("span", { class: "dd-box", "aria-hidden": "true" }, icon("check")), body);
      }
      return h("button", {
        type: "button", class: "dd-opt" + (sel ? " selected" : ""), role: "option", "aria-selected": String(sel), disabled: o.disabled, title: o.title || null,
        onclick: () => { self.close(true); cfg.onToggle(o.value, true); paintTrigger(); },
      }, h("span", { class: "dd-radio", "aria-hidden": "true" }, icon("check")), body);
    }
    function paintList() {
      if (cfg.multi) {
        const vis = visible().filter((o) => !o.disabled);
        const allOn = vis.length > 0 && vis.every((o) => cfg.isSelected(o.value));
        put(actions,
          h("button", { type: "button", class: "link-btn", disabled: !vis.length, onclick: () => { cfg.onSetMany(vis.map((o) => o.value), !allOn); paintTrigger(); paintList(); } },
            allOn ? (query ? "Deselect matches" : "Deselect all") : (query ? `Select ${vis.length} match${vis.length === 1 ? "" : "es"}` : "Select all")),
          h("span", { class: "faint" }, cfg.countText ? cfg.countText() : ""),
          h("button", { type: "button", class: "link-btn", onclick: () => { cfg.onClear(); paintTrigger(); paintList(); } }, "Clear"));
      }
      put(noteEl, cfg.note ? cfg.note() : null);
      put(footEl, cfg.footer ? cfg.footer() : null);
      const st = cfg.status ? cfg.status() : null;
      const opts = visible();
      const kids = [];
      if (st && st.loading) kids.push(h("div", { class: "dd-empty" }, h("span", { class: "spinner", "aria-hidden": "true" }), st.loading));
      else if (st && st.error) kids.push(h("div", { class: "dd-empty error" }, icon("alert"), st.error));
      else {
        if (!opts.length) kids.push(h("div", { class: "dd-empty" }, query ? "No matches." : cfg.emptyText || "Nothing to show."));
        let group = null;
        opts.forEach((o) => {
          if (o.group && o.group !== group) {
            group = o.group;
            const g = group;
            const inGroup = opts.filter((x) => x.group === g && !x.disabled);
            const allOn = inGroup.length > 0 && inGroup.every((x) => cfg.isSelected(x.value));
            kids.push(h("div", { class: "dd-group" }, icon("folder"), h("span", { class: "grow" }, g),
              cfg.multi && inGroup.length ? h("button", { type: "button", class: "link-btn", onclick: () => { cfg.onSetMany(inGroup.map((x) => x.value), !allOn); paintTrigger(); paintList(); } }, allOn ? "None" : "All") : null));
          }
          kids.push(option(o));
        });
      }
      put(list, kids);
    }
    put(panel, search ? h("label", { class: "dd-search" }, icon("search"), search) : null, cfg.multi ? actions : null, noteEl, list, footEl);
    put(root, h("div", { class: "dd-label" }, cfg.label), trigger, panel);
    paintTrigger();
    return self;
  }

  // ------------------------------------------------------------------ Azure DevOps browser
  const ORG_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,49}$/;
  const repoKey = (r) => r.project + "/" + r.name;

  function browsePanel() {
    if (!state.browse) {
      let org = null;
      try { org = localStorage.getItem("ddf-org"); } catch (_) { /* ignore */ }
      state.browse = {
        org: org && ORG_RE.test(org) ? org : null, orgs: null, info: null,
        projects: null, projErr: null, projLoading: false, selProjects: new Set(), pseq: 0,
        repos: null, repoErr: null, repoLoading: false, selRepos: new Map(), rseq: 0,
      };
    }
    const B = state.browse;
    const err = h("div", { class: "form-error", role: "alert", hidden: true });
    const chips = h("div", { class: "chips" });
    const selInfo = h("span", { class: "sel-info" });
    const go = h("button", { type: "button", class: "btn primary go" });

    const setRepo = (key, on) => {
      if (!on) { B.selRepos.delete(key); return; }
      const r = (B.repos || []).find((x) => repoKey(x) === key);
      if (r && !r.disabled && !r.empty) B.selRepos.set(key, r);
    };

    const orgInput = h("input", { type: "text", placeholder: "Organization name", "aria-label": "Organization name", maxlength: "50", spellcheck: "false", autocomplete: "off" });
    const useOrg = () => {
      const v = orgInput.value.trim();
      if (!ORG_RE.test(v)) { toast("Enter a valid organization name (letters, digits, - _ .)"); orgInput.focus(); return; }
      orgDD.close(true);
      selectOrg(v);
    };
    orgInput.addEventListener("keydown", (e) => { if (e.key === "Enter") { e.preventDefault(); useOrg(); } });
    const orgFooter = h("div", { class: "dd-footer" }, h("span", { class: "faint" }, "Other organization"), h("div", { class: "dd-footer-row" }, orgInput, h("button", { type: "button", class: "btn sm", onclick: useOrg }, "Open")));

    const SOURCE = { demo: "Fictitious demo organization", config: "Configured on the server", sso: "Discovered from Microsoft sign-in", manual: "Entered manually" };
    const orgDD = dropdown({
      label: "Organization", icon: "building",
      options: () => {
        const list = (B.orgs || []).map((o) => ({ value: o.name, label: o.name, sub: SOURCE[o.source] }));
        if (B.org && !list.some((o) => o.value === B.org)) list.push({ value: B.org, label: B.org, sub: SOURCE.manual });
        return list;
      },
      isSelected: (v) => B.org === v,
      onToggle: (v) => selectOrg(v),
      summary: () => (B.org ? { text: B.org } : { text: B.orgs === null ? "Loading…" : "Choose an organization", placeholder: true }),
      status: () => (B.orgs === null ? { loading: "Discovering organizations…" } : null),
      note: () => (B.info && B.info.discovery_error ? h("div", { class: "dd-note" }, icon("info"), B.info.discovery_error) : null),
      footer: () => (B.info && B.info.restricted ? null : orgFooter),
      emptyText: "No organizations found.",
    });
    const projDD = dropdown({
      label: "Projects", icon: "layers", multi: true, search: true, searchPlaceholder: "Filter projects",
      isDisabled: () => !B.org,
      options: () => (B.projects || []).map((p) => ({ value: p.name, label: p.name, sub: p.description || null, meta: p.visibility === "public" ? "public" : null })),
      isSelected: (v) => B.selProjects.has(v),
      onToggle: (v, on) => { if (on) B.selProjects.add(v); else B.selProjects.delete(v); projectsChanged(); },
      onSetMany: (vals, on) => { vals.forEach((v) => (on ? B.selProjects.add(v) : B.selProjects.delete(v))); projectsChanged(); },
      onClear: () => { B.selProjects.clear(); projectsChanged(); },
      summary: () => {
        const k = B.selProjects.size;
        if (!B.org) return { text: "Choose an organization first", placeholder: true };
        if (!k) return { text: B.projLoading ? "Loading projects…" : B.projErr ? "Projects unavailable" : "Select projects", placeholder: true };
        return { text: k === 1 ? [...B.selProjects][0] : `${k} projects selected` };
      },
      countText: () => (B.projects ? `${B.selProjects.size} of ${B.projects.length}` : ""),
      status: () => (B.projLoading ? { loading: "Loading projects…" } : B.projErr ? { error: B.projErr } : null),
      emptyText: "No projects visible to the server's credentials.",
    });
    const repoDD = dropdown({
      label: "Repositories", icon: "git", multi: true, search: true, searchPlaceholder: "Filter repositories",
      isDisabled: () => !B.selProjects.size,
      options: () => (B.repos || []).map((r) => ({
        value: repoKey(r), label: r.name, group: r.project,
        sub: [r.default_branch, fmtBytes(r.size)].filter(Boolean).join(" · ") || null,
        disabled: r.disabled || r.empty, reason: r.disabled ? "disabled" : r.empty ? "empty" : r.fork ? "fork" : null,
        title: r.disabled ? "Disabled in Azure DevOps: it cannot be cloned" : r.empty ? "Empty repository: nothing to scan" : null,
      })),
      isSelected: (v) => B.selRepos.has(v),
      onToggle: (v, on) => { setRepo(v, on); paintSelection(); },
      onSetMany: (vals, on) => { vals.forEach((v) => setRepo(v, on)); paintSelection(); },
      onClear: () => { B.selRepos.clear(); paintSelection(); },
      summary: () => {
        const k = B.selRepos.size;
        if (!B.selProjects.size) return { text: "Select projects first", placeholder: true };
        if (!k) return { text: B.repoLoading ? "Loading repositories…" : "Select repositories", placeholder: true };
        return { text: k === 1 ? [...B.selRepos.values()][0].name : `${k} repositories selected` };
      },
      countText: () => (B.repos ? `${B.selRepos.size} of ${B.repos.filter((r) => !r.disabled && !r.empty).length}` : ""),
      status: () => (B.repoLoading ? { loading: "Loading repositories…" } : B.repoErr && !(B.repos || []).length ? { error: B.repoErr } : null),
      note: () => (B.repoErr && (B.repos || []).length ? h("div", { class: "dd-note" }, icon("alert"), B.repoErr) : null),
      emptyText: "No repositories in the selected projects.",
    });

    function refreshAll() { orgDD.refresh(); projDD.refresh(); repoDD.refresh(); paintSelection(); }

    async function selectOrg(name) {
      if (B.org === name && (B.projects || B.projLoading)) return;
      B.org = name;
      try { localStorage.setItem("ddf-org", name); } catch (_) { /* ignore */ }
      B.projects = null; B.projErr = null; B.selProjects.clear();
      B.repos = null; B.repoErr = null; B.selRepos.clear(); B.rseq += 1;
      B.projLoading = true;
      refreshAll();
      const seq = ++B.pseq;
      try {
        const res = await api("/api/azure/projects?org=" + encodeURIComponent(name));
        if (seq !== B.pseq) return;
        B.projects = res.projects;
      } catch (ex) {
        if (seq !== B.pseq) return;
        B.projErr = ex.message;
      }
      B.projLoading = false;
      refreshAll();
      if (B.projects && B.projects.length === 1) { B.selProjects.add(B.projects[0].name); projectsChanged(); }
    }

    let repoTimer = null;
    function projectsChanged() {
      for (const [k, r] of [...B.selRepos]) if (!B.selProjects.has(r.project)) B.selRepos.delete(k);
      clearTimeout(repoTimer);
      B.rseq += 1;
      if (!B.selProjects.size) { B.repos = null; B.repoErr = null; B.repoLoading = false; refreshAll(); return; }
      B.repoLoading = true;
      refreshAll();
      repoTimer = setTimeout(loadRepos, 250);
    }
    async function loadRepos() {
      const seq = ++B.rseq;
      const qs = new URLSearchParams({ org: B.org });
      [...B.selProjects].forEach((p) => qs.append("project", p));
      try {
        const res = await api("/api/azure/repos?" + qs.toString());
        if (seq !== B.rseq) return;
        B.repos = res.repos;
        const errs = Object.entries(res.errors || {});
        B.repoErr = errs.length ? errs.map(([p, m]) => `${p}: ${m}`).join(" · ") : null;
      } catch (ex) {
        if (seq !== B.rseq) return;
        B.repos = [];
        B.repoErr = ex.message;
      }
      B.repoLoading = false;
      const byKey = new Map((B.repos || []).map((r) => [repoKey(r), r]));
      for (const k of [...B.selRepos.keys()]) { if (byKey.has(k)) B.selRepos.set(k, byKey.get(k)); else B.selRepos.delete(k); }
      refreshAll();
    }

    function paintSelection() {
      const sel = [...B.selRepos.values()];
      const k = sel.length;
      go.disabled = !k;
      put(go, icon("shieldCheck"), k > 1 ? `Scan ${k} repositories` : "Scan repository");
      const projects = new Set(sel.map((r) => r.project)).size;
      put(selInfo, k ? `${k} repositor${k === 1 ? "y" : "ies"} in ${projects} project${projects === 1 ? "" : "s"}${k > 1 ? " · consolidated report" : ""}` : "");
      put(chips, k
        ? [sel.slice(0, 12).map((r) => h("span", { class: "chip" }, h("span", { class: "faint" }, r.project + " /"), r.name,
            h("button", { type: "button", "aria-label": `Remove ${r.project}/${r.name}`, title: "Remove", onclick: () => { B.selRepos.delete(repoKey(r)); repoDD.refresh(); paintSelection(); } }, icon("x")))),
          k > 12 ? h("span", { class: "chip more" }, `+${k - 12} more`) : null,
          h("button", { type: "button", class: "link-btn", onclick: () => { B.selRepos.clear(); repoDD.refresh(); paintSelection(); } }, "Clear")]
        : h("span", { class: "faint" }, !B.org ? "Choose an organization to list its projects." : !B.selProjects.size ? "Select one or more projects, then tick the repositories to scan." : "Tick one or more repositories. Two or more produce a consolidated report."));
    }

    go.addEventListener("click", async () => {
      const sel = [...B.selRepos.values()];
      if (!sel.length) return;
      err.hidden = true;
      go.disabled = true;
      put(go, icon("refresh"), "Starting…");
      try {
        if (sel.length === 1) {
          const res = await api("/api/scans", { method: "POST", body: JSON.stringify({ url: sel[0].scan_url, ...scanBody() }) });
          state.tab = "overview";
          location.hash = "#/scan/" + res.id;
        } else {
          const res = await api("/api/batches", { method: "POST", body: JSON.stringify({ org: B.org, repos: sel.map((r) => ({ project: r.project, name: r.name })), ...scanBody() }) });
          state.btab = "overview";
          location.hash = "#/batch/" + res.id;
        }
      } catch (ex) {
        put(err, icon("alert"), ex.message);
        err.hidden = false;
        paintSelection();
      }
    });

    paintSelection();
    if (B.orgs === null) {
      api("/api/azure/orgs").then((res) => {
        B.orgs = res.orgs;
        B.info = res;
        const names = res.orgs.map((o) => o.name);
        if (res.restricted && B.org && !names.includes(B.org)) B.org = null;
        if (names.length && (!B.org || !names.includes(B.org))) B.org = names.includes(B.org) ? B.org : names[0];
        refreshAll();
        if (B.org) { const o = B.org; B.org = null; selectOrg(o); }
      }).catch((ex) => { B.orgs = []; B.info = { discovery_error: ex.message }; refreshAll(); });
    }

    return [
      h("div", { class: "browse card" },
        h("div", { class: "browse-grid" }, orgDD.root, projDD.root, repoDD.root),
        h("div", { class: "browse-foot" }, h("div", { class: "browse-sel" }, chips, selInfo), go)),
      err,
      h("div", { class: "form-hint" }, icon("lock"), "Listing uses the server's Azure DevOps credentials; nothing leaves this server except read-only calls to dev.azure.com."),
    ];
  }

  // ------------------------------------------------------------------ GitHub browser
  // GitHub has no projects: pick an organization (or a user account), then its repositories.
  const GH_OWNER_RE = /^[A-Za-z0-9](?:[A-Za-z0-9]|-(?=[A-Za-z0-9])){0,38}$/;

  function githubBrowsePanel() {
    if (!state.ghBrowse) {
      let owner = null;
      try { owner = localStorage.getItem("ddf-gh-owner"); } catch (_) { /* ignore */ }
      state.ghBrowse = {
        owner: owner && GH_OWNER_RE.test(owner) ? owner : null, owners: null, info: null,
        repos: null, repoErr: null, repoLoading: false, sel: new Map(), seq: 0,
      };
    }
    const G = state.ghBrowse;
    const err = h("div", { class: "form-error", role: "alert", hidden: true });
    const chips = h("div", { class: "chips" });
    const selInfo = h("span", { class: "sel-info" });
    const go = h("button", { type: "button", class: "btn primary go" });
    const scannable = (r) => !r.disabled && !r.empty;
    const setRepo = (name, on) => {
      if (!on) { G.sel.delete(name); return; }
      const r = (G.repos || []).find((x) => x.name === name);
      if (r && scannable(r)) G.sel.set(name, r);
    };

    const ownerInput = h("input", { type: "text", placeholder: "Organization or user", "aria-label": "GitHub organization or user name", maxlength: "39", spellcheck: "false", autocomplete: "off" });
    const useOwner = () => {
      const v = ownerInput.value.trim();
      if (!GH_OWNER_RE.test(v)) { toast("Enter a valid GitHub organization or user name (letters, digits and single hyphens)"); ownerInput.focus(); return; }
      ownerDD.close(true);
      selectOwner(v);
    };
    ownerInput.addEventListener("keydown", (e) => { if (e.key === "Enter") { e.preventDefault(); useOwner(); } });
    const ownerFooter = h("div", { class: "dd-footer" }, h("span", { class: "faint" }, "Other organization or user"), h("div", { class: "dd-footer-row" }, ownerInput, h("button", { type: "button", class: "btn sm", onclick: useOwner }, "Open")));

    const SOURCE = { demo: "Fictitious demo organization", config: "Configured on the server", sso: "From your GitHub sign-in", manual: "Entered manually" };
    const ownerDD = dropdown({
      label: "Organization or user", icon: "building",
      options: () => {
        const list = (G.owners || []).map((o) => ({ value: o.name, label: o.name, sub: o.kind === "user" ? "Your account" : SOURCE[o.source] }));
        if (G.owner && !list.some((o) => o.value === G.owner)) list.push({ value: G.owner, label: G.owner, sub: SOURCE.manual });
        return list;
      },
      isSelected: (v) => G.owner === v,
      onToggle: (v) => selectOwner(v),
      summary: () => (G.owner ? { text: G.owner } : { text: G.owners === null ? "Loading…" : "Choose an organization or user", placeholder: true }),
      status: () => (G.owners === null ? { loading: "Listing your organizations…" } : null),
      note: () => (G.info && G.info.discovery_error ? h("div", { class: "dd-note" }, icon("info"), G.info.discovery_error) : null),
      footer: () => (G.info && G.info.restricted ? null : ownerFooter),
      emptyText: "No organizations found.",
    });
    const repoDD = dropdown({
      label: "Repositories", icon: "git", multi: true, search: true, searchPlaceholder: "Filter repositories",
      isDisabled: () => !G.owner,
      options: () => (G.repos || []).map((r) => ({
        value: r.name, label: r.name,
        sub: [r.visibility, r.default_branch, fmtBytes(r.size)].filter(Boolean).join(" · ") || null,
        disabled: !scannable(r), reason: r.disabled ? "disabled" : r.empty ? "empty" : r.archived ? "archived" : r.fork ? "fork" : null,
        title: r.disabled ? "Disabled on GitHub: it cannot be cloned" : r.empty ? "Empty repository: nothing to scan" : r.description || null,
      })),
      isSelected: (v) => G.sel.has(v),
      onToggle: (v, on) => { setRepo(v, on); paintSelection(); },
      onSetMany: (vals, on) => { vals.forEach((v) => setRepo(v, on)); paintSelection(); },
      onClear: () => { G.sel.clear(); paintSelection(); },
      summary: () => {
        const k = G.sel.size;
        if (!G.owner) return { text: "Choose an organization or user first", placeholder: true };
        if (!k) return { text: G.repoLoading ? "Loading repositories…" : G.repoErr ? "Repositories unavailable" : "Select repositories", placeholder: true };
        return { text: k === 1 ? [...G.sel.keys()][0] : `${k} repositories selected` };
      },
      countText: () => (G.repos ? `${G.sel.size} of ${G.repos.filter(scannable).length}` : ""),
      status: () => (G.repoLoading ? { loading: "Loading repositories…" } : G.repoErr ? { error: G.repoErr } : null),
      emptyText: "No repositories visible to the server's GitHub credentials.",
    });

    function refreshAll() { ownerDD.refresh(); repoDD.refresh(); paintSelection(); }

    async function selectOwner(name) {
      if (G.owner === name && (G.repos || G.repoLoading)) return;
      G.owner = name;
      try { localStorage.setItem("ddf-gh-owner", name); } catch (_) { /* ignore */ }
      G.repos = null; G.repoErr = null; G.sel.clear(); G.repoLoading = true;
      refreshAll();
      const seq = ++G.seq;
      try {
        const res = await api("/api/github/repos?owner=" + encodeURIComponent(name));
        if (seq !== G.seq) return;
        G.repos = res.repos;
      } catch (ex) {
        if (seq !== G.seq) return;
        G.repos = [];
        G.repoErr = ex.message;
      }
      G.repoLoading = false;
      refreshAll();
    }

    function paintSelection() {
      const sel = [...G.sel.values()];
      const k = sel.length;
      go.disabled = !k;
      put(go, icon("shieldCheck"), k > 1 ? `Scan ${k} repositories` : "Scan repository");
      put(selInfo, k ? `${k} repositor${k === 1 ? "y" : "ies"} of ${G.owner}${k > 1 ? " · consolidated report" : ""}` : "");
      put(chips, k
        ? [sel.slice(0, 12).map((r) => h("span", { class: "chip" }, h("span", { class: "faint" }, G.owner + " /"), r.name,
            h("button", { type: "button", "aria-label": `Remove ${G.owner}/${r.name}`, title: "Remove", onclick: () => { G.sel.delete(r.name); repoDD.refresh(); paintSelection(); } }, icon("x")))),
          k > 12 ? h("span", { class: "chip more" }, `+${k - 12} more`) : null,
          h("button", { type: "button", class: "link-btn", onclick: () => { G.sel.clear(); repoDD.refresh(); paintSelection(); } }, "Clear")]
        : h("span", { class: "faint" }, !G.owner ? "Choose an organization or user to list its repositories." : "Tick one or more repositories. Two or more produce a consolidated report."));
    }

    go.addEventListener("click", async () => {
      const sel = [...G.sel.values()];
      if (!sel.length) return;
      err.hidden = true;
      go.disabled = true;
      put(go, icon("refresh"), "Starting…");
      try {
        if (sel.length === 1) {
          const res = await api("/api/scans", { method: "POST", body: JSON.stringify({ url: sel[0].scan_url, ...scanBody() }) });
          state.tab = "overview";
          location.hash = "#/scan/" + res.id;
        } else {
          const res = await api("/api/batches", { method: "POST", body: JSON.stringify({ platform: "github", org: G.owner, repos: sel.map((r) => ({ name: r.name })), ...scanBody() }) });
          state.btab = "overview";
          location.hash = "#/batch/" + res.id;
        }
      } catch (ex) {
        put(err, icon("alert"), ex.message);
        err.hidden = false;
        paintSelection();
      }
    });

    const reopen = () => { if (G.owner) { const o = G.owner; G.owner = null; selectOwner(o); } };
    paintSelection();
    if (G.owners === null) {
      api("/api/github/owners").then((res) => {
        G.owners = res.owners;
        G.info = res;
        const names = res.owners.map((o) => o.name);
        if (res.restricted && G.owner && !names.includes(G.owner)) G.owner = null;
        if (!G.owner && names.length) G.owner = names[0];
        refreshAll();
        reopen();
      }).catch((ex) => { G.owners = []; G.info = { discovery_error: ex.message }; refreshAll(); reopen(); });
    } else if (G.owner && G.repos === null && !G.repoLoading) {
      reopen();
    }

    return [
      h("div", { class: "browse card" },
        h("div", { class: "browse-grid two" }, ownerDD.root, repoDD.root),
        h("div", { class: "browse-foot" }, h("div", { class: "browse-sel" }, chips, selInfo), go)),
      err,
      h("div", { class: "form-hint" }, icon("lock"), "Listing uses the server's GitHub credentials; nothing leaves this server except read-only calls to api.github.com and github.com."),
    ];
  }

  // ------------------------------------------------------------------ recent lists
  function minibar(t) {
    return h("div", { class: "minibar", title: SEVS.slice(0, 4).map((k) => `${SEV_LABEL[k]}: ${t[k] || 0}`).join(" · ") },
      SEVS.slice(0, 4).filter((k) => t[k]).map((k) => h("span", { style: { flex: String(t[k]), background: sevColor(k) } })));
  }
  function runStatus(s) {
    return s.status === "done" ? h("span", { class: "status pass" }, icon("checkCircle"), "Done")
      : s.status === "failed" ? h("span", { class: "status fail", title: s.error || "" }, icon("xCircle"), "Failed")
      : h("span", { class: "status warn" }, icon("clock"), Math.round((s.progress || 0) * 100) + "%");
  }
  const sum4 = (t) => SEVS.slice(0, 4).reduce((a, k) => a + ((t || {})[k] || 0), 0);

  async function loadBatches(card) {
    let list = [];
    try { list = (await api("/api/batches?limit=12")).batches; } catch (_) { /* ignore */ }
    if (!list.length) { card.hidden = true; return; }
    card.hidden = false;
    const body = card.querySelector(".card-body");
    put(body, h("div", { class: "table-wrap" }, h("table", { class: "data" },
      h("thead", {}, h("tr", {}, h("th", {}, "Report"), h("th", {}, "Avg score"), h("th", {}, "Findings"), h("th", {}, "Repositories"), h("th", {}, "Status"), h("th", {}, "Started"), h("th", {}, ""))),
      h("tbody", {}, list.map((b) => h("tr", { class: "clickable", onclick: () => { state.btab = "overview"; location.hash = "#/batch/" + b.id; } },
        h("td", {}, h("div", { class: "cell-title" }, icon("layers"), " ", b.name), h("div", { class: "cell-sub" }, b.repos.slice(0, 4).map((x) => x.split("/").pop()).join(", ") + (b.repos.length > 4 ? ` +${b.repos.length - 4}` : ""))),
        h("td", { class: "nowrap" }, b.grade ? [h("span", { class: "grade " + b.grade }, b.grade), " ", h("span", { class: "muted num" }, String(b.score)), b.min_score !== null && b.min_score !== b.score ? h("span", { class: "faint num" }, ` · min ${b.min_score}`) : null] : "—"),
        h("td", {}, b.done ? h("div", { class: "inline" }, minibar(b.totals), h("span", { class: "num muted" }, n(sum4(b.totals)))) : "—"),
        h("td", { class: "num" }, `${b.done}/${b.total}`, b.failed ? h("span", { class: "faint" }, ` · ${b.failed} failed`) : null),
        h("td", {}, runStatus(b)),
        h("td", { class: "muted" }, when(b.created_at)),
        h("td", { class: "num" }, h("button", {
          class: "btn ghost icon-only sm", "aria-label": "Delete consolidated report", title: "Delete report and its scans",
          onclick: async (e) => { e.stopPropagation(); if (!confirm(`Delete "${b.name}", its ${b.total} repository scans and all reviewer notes?`)) return; await api("/api/batches/" + b.id, { method: "DELETE" }); loadBatches(card); },
        }, icon("trash"))),
      ))))));
  }

  // Local folder scans: file:///C:/code/my%20repo is shown as C:/code/my repo with Windows separators.
  function shownUrl(u) {
    if (!/^file:\/\//i.test(u || "")) return u;
    let p = u.slice(7);
    try { p = decodeURIComponent(p); } catch (_) { /* keep as is */ }
    return /^\/[A-Za-z]:/.test(p) ? p.slice(1).replace(/\//g, "\\") : p;
  }

  async function loadRecent(body) {
    let scans = [];
    try { scans = (await api("/api/scans?limit=20&standalone=1")).scans; } catch (_) { /* ignore */ }
    if (!scans.length) { put(body, h("div", { class: "empty" }, icon("search"), "No single-repository scans yet.")); return; }
    const rows = scans.map((s) => h("tr", { class: "clickable", onclick: () => { state.tab = "overview"; location.hash = "#/scan/" + s.id; } },
      h("td", {}, h("div", { class: "cell-title" }, s.provider === "local" || s.provider === "folder" ? [icon("folder"), " "] : null, s.display_name || s.url), h("div", { class: "cell-sub mono" }, shownUrl(s.url))),
      h("td", { class: "nowrap" }, s.grade ? h("span", { class: "nowrap" }, h("span", { class: "grade " + s.grade }, s.grade), " ", h("span", { class: "muted num" }, String(s.score))) : "—"),
      h("td", {}, s.totals ? h("div", { class: "inline" }, minibar(s.totals), h("span", { class: "num muted" }, n(sum4(s.totals)))) : "—"),
      h("td", {}, runStatus(s)),
      h("td", { class: "muted" }, when(s.created_at)),
      h("td", { class: "num" }, h("button", {
        class: "btn ghost icon-only sm", "aria-label": "Delete scan", title: "Delete scan",
        onclick: async (e) => { e.stopPropagation(); if (!confirm("Delete this scan and its reviewer verdicts?")) return; await api("/api/scans/" + s.id, { method: "DELETE" }); loadRecent(body); },
      }, icon("trash"))),
    ));
    put(body, h("div", { class: "table-wrap" }, h("table", { class: "data" },
      h("thead", {}, h("tr", {}, h("th", {}, "Repository"), h("th", {}, "Score"), h("th", {}, "Findings"), h("th", {}, "Status"), h("th", {}, "Started"), h("th", {}, ""))),
      h("tbody", {}, rows))));
  }

  // ================================================================== scan loading & progress
  const STAGES = [
    ["clone", "Clone read-only mirror", "All branches, tags and history; no hooks, filters or checkout"],
    ["history", "Reconstruct history", "Commits, file changes and branch topology"],
    ["api", "Azure DevOps API", "Pull requests, push log, branch creators, policies, audit"],
    ["content", "Scan every file version", "Secrets, supply chain and WFX Loot indicators"],
    ["checks", "Run validations", "Branch, PR, push, history, policy and threat checks"],
    ["report", "Score & report", "Posture score, checklist and top anomalies"],
  ];

  async function loadScan(id, first) {
    let scan;
    try { scan = await api("/api/scans/" + id); } catch (ex) {
      put(app, h("div", { class: "card progress-card" }, h("h2", {}, "Scan not found"), h("p", { class: "muted" }, ex.message), h("a", { class: "btn", href: "#/" }, "Back")));
      return;
    }
    if (state.scanId !== id) return;
    state.scan = scan;
    if (scan.status === "done") {
      state.report = scan.report;
      state.vmap[id] = scan.verdicts || {};
      state.byId = Object.fromEntries(state.report.findings.map((f) => [f.id, f]));
      if (first) state.open = new Set();
      renderReport();
      return;
    }
    state.report = null;
    renderProgress(scan);
    if (scan.status === "queued" || scan.status === "running") state.poll = setTimeout(() => loadScan(id, false), 900);
  }

  function renderProgress(scan) {
    document.title = "Scanning… · DDF-Paw";
    const idx = Math.max(0, STAGES.findIndex(([k]) => k === scan.stage));
    const failed = scan.status === "failed";
    const pct = Math.round((scan.progress || 0) * 100);
    const started = new Date(scan.created_at).getTime();
    const secs = Math.max(0, Math.round((Date.now() - started) / 1000));
    put(app, h("div", { class: "card progress-card" },
      h("div", { class: "progress-title" }, h("div", { class: "cap-icon" }, icon(failed ? "alert" : "shield")),
        h("div", {}, h("h2", {}, failed ? "Scan failed" : "Scanning repository"), h("div", { class: "muted mono" }, scan.display_name || scan.url))),
      h("div", { class: "bar", role: "progressbar", "aria-valuenow": String(pct), "aria-valuemin": "0", "aria-valuemax": "100" }, h("span", { style: { width: (failed ? 100 : pct) + "%" } })),
      h("div", { class: "progress-meta" }, h("span", {}, scan.message || ""), h("span", { class: "num" }, failed ? "" : `${pct}% · ${secs}s`)),
      failed ? h("div", { class: "error-box" }, h("b", {}, "What went wrong: "), scan.error || "Unknown error") : null,
      h("ol", { class: "stages" }, STAGES.map(([key, title, sub], i) => {
        if (key === "api" && isGitHubUrl(scan.url)) [title, sub] = ["GitHub API", "Pull requests, reviews, comments, activity log, branch protection, audit"];
        const cls = failed ? (i < idx ? "done" : "") : i < idx ? "done" : i === idx && scan.status === "running" ? "active" : "";
        return h("li", { class: cls }, h("span", { class: "stage-dot" }, i < idx ? icon("check") : null),
          h("div", {}, h("div", {}, title), h("div", { class: "faint", style: { fontSize: "12px" } }, sub)));
      })),
      h("div", { style: { display: "flex", gap: "8px", marginTop: "18px" } }, h("a", { class: "btn", href: "#/" }, "Back to scans"),
        failed ? h("button", { class: "btn primary", onclick: () => rescan(scan.url) }, icon("refresh"), "Retry") : null),
    ));
  }

  async function rescan(url, scan) {
    try {
      const local = /^file:/i.test(url || "");
      const res = await api("/api/scans", { method: "POST", body: JSON.stringify({ ...(local ? { path: url } : { url }), ...scanBodyFrom(scan) }) });
      state.tab = "overview";
      location.hash = "#/scan/" + res.id;
    } catch (ex) { toast(ex.message); }
  }

  // ================================================================== report
  function counts(list, key) { const o = {}; list.forEach((x) => { o[x[key]] = (o[x[key]] || 0) + 1; }); return o; }
  const caps = () => new Set(state.report.capabilities || []);

  function renderReport() {
    const r = state.report;
    renderTopbar();
    document.title = `${r.repo.display_name} · DDF-Paw`;
    const cl = r.checklist;
    const st = counts(cl, "status");
    const findings = r.findings;
    const pack = (r.threat_packs || [])[0];

    const tabs = [
      ["overview", "Overview", null, "chart"],
      ["checklist", "Checklist", cl.length, "policy"],
      ["findings", "Findings", findings.filter((f) => f.severity !== "info").length, "alert"],
      ["branches", "Branches", r.branches.length + r.deleted_branches.length, "branch"],
      ["prs", "Pull requests", r.pull_requests.length, "pr"],
      ["pushes", "Push log", r.ref_events.length, "push"],
    ];
    if (pack) tabs.push(["threat", pack.name, pack.findings, "target"]);
    if (!tabs.some(([k]) => k === state.tab)) state.tab = "overview";

    const tabBar = h("div", { class: "tabs", role: "tablist" }, tabs.map(([key, label, count, ic]) => h("button", {
      class: "tab" + (key === "threat" ? " threat" : ""), role: "tab", "aria-selected": String(state.tab === key),
      onclick: () => { state.tab = key; history.replaceState(null, "", `#/scan/${state.scanId}/${key}`); renderReport(); },
    }, icon(ic), label, count !== null ? h("span", { class: "count" }, n(count)) : null)));

    const content = h("div", {});
    put(app, renderHeader(r), renderGaps(r), renderSummary(r, st), tabBar, content);
    ({ overview: renderOverview, checklist: renderChecklistTab, findings: renderFindingsTab, branches: renderBranchesTab,
       prs: renderPRTab, pushes: renderPushTab, threat: renderThreatTab })[state.tab](content, r);
  }

  const PROVIDER_LABEL = { azure: "Azure Repos", github: "GitHub", generic: "Git remote", local: "Local git repository", folder: "Local folder snapshot" };
  const PROVIDER_ICON = { azure: "shield", github: "git", generic: "git", local: "git", folder: "folder" };
  const apiName = (r) => (reportPlatform(r) === "github" ? "GitHub" : "Azure DevOps");
  const prLabel = (r, id) => (reportPlatform(r) === "github" ? "#" : "!") + id;

  function renderHeader(r) {
    const repo = r.repo;
    const s = r.stats;
    return h("div", { class: "report-head" },
      h("div", {},
        h("div", { class: "crumbs" }, h("a", { href: "#/" }, "Scans"), icon("chevRight"),
          state.scan && state.scan.batch ? [h("a", { href: "#/batch/" + state.scan.batch.id }, state.scan.batch.name), icon("chevRight")] : null,
          repo.path ? "Local folder" : (repo.organization || repo.host), repo.project ? [icon("chevRight"), repo.project] : null),
        h("h1", { class: "report-title" }, repo.repository),
        h("div", { class: "meta-row" },
          h("span", { class: "tag" }, icon(PROVIDER_ICON[repo.provider] || "shield"), PROVIDER_LABEL[repo.provider] || repo.provider),
          repo.path ? h("span", { class: "tag mono", title: "Folder on the DDF-Paw machine" }, repo.path) : null,
          scanModeTag(r.scan),
          repo.default_branch ? h("span", { class: "tag mono" }, icon("branch"), repo.default_branch) : null,
          h("span", {}, "Scanned ", when(r.scanned_at)), h("span", { class: "faint" }, "·"),
          h("span", {}, repo.provider === "folder"
            ? `Snapshot of the folder's files · ${n(s.blobs_scanned)} files scanned · ${r.duration_s}s`
            : r.scan && r.scan.mode === "range"
              ? `${n(s.commits_in_range || 0)} of ${n(s.commits)} commits in range · ${n(s.blobs_scanned)} file versions scanned · ${r.duration_s}s`
              : `${n(s.commits)} commits · ${n(s.blobs_scanned)} file versions · ${n(s.contributors)} contributors · ${r.duration_s}s`),
        ),
      ),
      h("div", { class: "actions" },
        h("a", { class: "btn", href: `/api/scans/${state.scanId}/checklist.csv` }, icon("download"), "Checklist CSV"),
        h("a", { class: "btn", href: `/api/scans/${state.scanId}/report.json` }, icon("download"), "Report JSON"),
        state.scan && !/\(demo\)$/.test(state.scan.display_name || "") ? h("button", { class: "btn primary", onclick: () => rescan(state.scan.url, r.scan) }, icon("refresh"), "Re-scan") : null,
      ),
    );
  }

  function renderGaps(r) {
    if (!r.gaps || !r.gaps.length) return null;
    return h("div", { class: "banner" }, icon("info"), h("div", {}, h("b", {}, "Coverage notes"), h("ul", {}, r.gaps.map((g) => h("li", {}, g)))));
  }

  function renderSummary(r, st) {
    const t = r.totals;
    const s = r.stats;
    const scoreColor = r.score >= 75 ? C.cssVar("--good") : r.score >= 50 ? C.cssVar("--sev-medium") : C.cssVar("--sev-critical");
    const meter = h("div", { class: "meter", style: { background: "var(--surface-3)" }, role: "img", "aria-label": `Score ${r.score} of 100` },
      h("span", { style: { flex: "0 0 " + Math.max(2, r.score) + "%", background: scoreColor, borderRadius: "999px" } }));
    const hasPR = caps().has("prs");
    return h("div", { class: "summary" },
      h("div", { class: "card hero-tile" },
        h("div", { class: "hero-label" }, icon("shieldCheck"), "Security posture score"),
        h("div", { class: "hero-figure" }, h("span", { class: "value" }, String(r.score)), h("span", { class: "unit" }, "/100"), h("span", { class: "grade " + r.grade, title: "Grade" }, r.grade)),
        meter,
        h("div", { class: "hero-foot" }, `${st.fail || 0} failed · ${st.warn || 0} warnings · ${st.pass || 0} passed · ${st.na || 0} not evaluated`),
      ),
      h("div", { class: "card sev-tiles span-2" }, ["critical", "high", "medium", "low"].map((sv) => h("div", {
        class: "sev-tile " + sv, tabindex: "0", role: "button", "aria-label": `${SEV_LABEL[sv]} findings: ${t[sv]}`,
        onclick: () => { state.f.fsev = sv; state.tab = "findings"; renderReport(); },
        onkeydown: (e) => { if (e.key === "Enter") e.currentTarget.click(); },
      }, h("span", { class: "stat-label" }, icon(SEV_ICON[sv]), SEV_LABEL[sv]), h("span", { class: "stat-value" }, n(t[sv]))))),
      h("div", { class: "card stat" }, h("span", { class: "stat-label" }, icon("branch"), "Branches"), h("span", { class: "stat-value" }, n(s.branches_active)),
        h("span", { class: "stat-sub" }, `${n(s.branches_feature)} feature · ${n(s.branches_deleted)} deleted · ${n(s.branches_stale)} stale`)),
      h("div", { class: "card stat" }, h("span", { class: "stat-label" }, icon("pr"), "Pull requests"), h("span", { class: "stat-value" }, hasPR ? n(s.prs_total) : "—"),
        h("span", { class: "stat-sub" }, hasPR ? `${n(s.prs_flagged)} flagged · ${n(s.prs_active)} active` : `Needs the ${apiName(r)} API`)),
    );
  }

  // ------------------------------------------------------------------ chart card with table view
  function chartCard(title, sub, draw, table, extraClass) {
    const body = h("div", { class: "card-body" });
    let showTable = false;
    const toggle = h("button", { class: "chart-toggle", "aria-pressed": "false" }, icon("table"), "Table");
    const paint = () => {
      put(body);
      put(toggle, icon(showTable ? "chart" : "table"), showTable ? "Chart" : "Table");
      toggle.setAttribute("aria-pressed", String(showTable));
      if (showTable) {
        body.append(h("div", { class: "table-wrap" }, h("table", { class: "data" },
          h("thead", {}, h("tr", {}, table.columns.map((c, i) => h("th", { class: i ? "num" : "" }, c)))),
          h("tbody", {}, table.rows.map((row) => h("tr", {}, row.map((cell, i) => h("td", { class: i ? "num" : "" }, typeof cell === "number" ? n(cell) : cell))))))));
      } else {
        const holder = h("div", {});
        body.append(holder);
        draw(holder);
      }
    };
    toggle.addEventListener("click", () => { showTable = !showTable; paint(); });
    const card = h("div", { class: "card " + (extraClass || "") }, h("div", { class: "card-head" }, h("div", {}, h("h3", { class: "card-title" }, title), sub ? h("p", { class: "card-sub" }, sub) : null), table ? toggle : null), body);
    paint();
    return card;
  }

  // ------------------------------------------------------------------ overview
  function renderOverview(root, r) {
    const findings = r.findings.filter((f) => f.severity !== "info");
    const t = r.totals;
    const top = r.top_anomalies.map((id) => state.byId[id]).filter(Boolean);

    const anomalies = h("div", { class: "card" },
      h("div", { class: "card-head" }, h("div", {}, h("h3", { class: "card-title" }, "Top anomalies"), h("p", { class: "card-sub" }, "Highest-severity findings, at most two per check")),
        h("button", { class: "chart-toggle", onclick: () => { state.tab = "findings"; renderReport(); } }, "All findings", icon("arrowRight"))),
      h("div", { style: { marginTop: "12px" } }, top.length ? h("ol", { class: "anomalies" }, top.map((f, i) => h("li", {
        class: "anomaly", tabindex: "0", onclick: () => openFinding(f.id), onkeydown: (e) => { if (e.key === "Enter") openFinding(f.id); },
      }, h("span", { class: "rank" }, String(i + 1).padStart(2, "0")),
        h("div", {}, h("div", { class: "a-title" }, sevBadge(f.severity), f.title), h("div", { class: "a-desc" }, f.description),
          h("div", { class: "a-meta" }, h("span", { class: "kbd-id" }, f.check_id), f.actor ? h("span", {}, icon("user"), f.actor) : null, f.when ? h("span", {}, icon("clock"), when(f.when)) : null,
            f.threat ? h("span", {}, icon("target"), "WFX Loot") : null)),
        verdictControl(f.id, true),
      ))) : h("div", { class: "empty" }, icon("shieldCheck"), "No anomalies found.")),
    );

    const sevParts = SEVS.map((sv) => ({ label: SEV_LABEL[sv], value: t[sv] || 0, color: sevColor(sv), ink: sv === "medium" ? "#0b0b0b" : "#ffffff" })).filter((p) => p.label !== "Info");
    const sevCard = chartCard("Findings by severity", `${n(findings.length)} findings across ${r.checklist.filter((c) => c.total_findings).length} checks`,
      (el) => C.segmented(el, sevParts, { ariaLabel: "Findings by severity" }),
      { columns: ["Severity", "Findings"], rows: sevParts.map((p) => [p.label, p.value]) });

    const st = counts(r.checklist, "status");
    const stParts = [
      { label: "Failed", value: st.fail || 0, color: C.cssVar("--sev-critical") },
      { label: "Warnings", value: st.warn || 0, color: C.cssVar("--sev-medium"), ink: "#0b0b0b" },
      { label: "Passed", value: st.pass || 0, color: C.cssVar("--good") },
      { label: "Not evaluated", value: st.na || 0, color: C.cssVar("--sev-info") },
    ];
    const reviewed = r.checklist.filter((c) => vOf(state.scanId)[c.id] && vOf(state.scanId)[c.id].verdict).length;
    const stCard = chartCard("Checklist results", `${reviewed} of ${r.checklist.length} items reviewed`,
      (el) => C.segmented(el, stParts, { inside: "value", ariaLabel: "Checklist results" }),
      { columns: ["Result", "Checks"], rows: stParts.map((p) => [p.label, p.value]) });

    const EVENT_KINDS = {
      delete: { label: "Branch deleted outside a PR", color: C.cssVar("--sev-high") },
      force: { label: "Force push", color: C.cssVar("--sev-critical") },
      bypass: { label: "Policy bypass", color: C.cssVar("--sev-medium") },
      "tag-update": { label: "Tag moved", color: C.cssVar("--s7") },
      "tag-force": { label: "Tag moved", color: C.cssVar("--s7") },
      "tag-delete": { label: "Tag deleted", color: C.cssVar("--s5") },
    };
    const pts = r.charts.activity.map((a) => ({ x: new Date(a.week + "T00:00:00Z"), y: a.commits }));
    const evs = r.charts.events.map((e) => ({ x: new Date(e.time), kind: e.kind, ref: e.ref, actor: e.actor }));
    const activity = chartCard("Commit activity & ref events", "Commits per week over the last 52 weeks of activity; markers show deletions, force pushes and policy bypasses",
      (el) => C.timeline(el, pts, evs, { eventKinds: EVENT_KINDS, seriesLabel: "commits", ariaLabel: "Weekly commits with ref events" }),
      { columns: ["Week", "Commits", "Events"], rows: r.charts.activity.map((a) => [a.week, a.commits, evs.filter((e) => e.x >= new Date(a.week + "T00:00:00Z") && e.x < new Date(new Date(a.week + "T00:00:00Z").getTime() + 6048e5)).length]) },
      "section-gap");

    const stackKeys = ["critical", "high", "medium", "low"].map((k) => ({ key: k, label: SEV_LABEL[k], color: sevColor(k) }));
    const cats = r.charts.by_category.map((c) => ({ label: c.category, values: c }));
    const catCard = chartCard("Findings by category", "Stacked by severity",
      (el) => C.hbars(el, cats, { stack: stackKeys, labelWidth: 160, ariaLabel: "Findings by category", onClick: (it) => { state.f.fcat = it.label; state.tab = "findings"; renderReport(); } }),
      { columns: ["Category", "Critical", "High", "Medium", "Low"], rows: r.charts.by_category.map((c) => [c.category, c.critical, c.high, c.medium, c.low]) });
    const actorCard = chartCard("Most implicated identities", "Findings attributed to an author, pusher or approver",
      (el) => C.hbars(el, r.charts.by_actor.map((a) => ({ label: a.actor, value: a.count })), { labelWidth: 160, seriesLabel: "findings", emptyText: "No attributed findings" }),
      { columns: ["Identity", "Findings"], rows: r.charts.by_actor.map((a) => [a.actor, a.count]) });

    const KIND_ORDER = [["feature", "Feature"], ["bugfix", "Bugfix"], ["hotfix", "Hotfix"], ["release", "Release"], ["user", "User"], ["other", "Other"]];
    const bk = r.charts.branch_kinds;
    const bParts = KIND_ORDER.map(([k, label], i) => ({ label, value: bk[k] || 0, color: C.cssVar("--s" + (i + 1)), ink: i === 3 ? "#0b0b0b" : "#ffffff" }));
    const mainline = (bk.default || 0) + (bk.mainline || 0) + (bk.automation || 0);
    if (mainline) bParts.push({ label: "Mainline/automation", value: mainline, color: C.cssVar("--sev-info") });
    const s = r.stats;
    const branchCard = chartCard("Branch composition", `${n(s.branches_active)} active · ${n(s.branches_deleted)} deleted · ${n(s.branches_stale)} stale`,
      (el) => { C.segmented(el, bParts.filter((p) => p.value > 0), { ariaLabel: "Branches by type" }); },
      { columns: ["Type", "Branches"], rows: bParts.map((p) => [p.label, p.value]) });

    const ps = r.charts.pr_status;
    const prParts = [["completed", "Completed"], ["active", "Active"], ["abandoned", "Abandoned"]].map(([k, label], i) => ({ label, value: ps[k] || 0, color: C.cssVar("--s" + (i + 1)) }));
    const prs = r.pull_requests;
    const completed = prs.filter((p) => p.status === "completed");
    const rate = (flag) => completed.length ? Math.round((completed.filter((p) => p.flags.includes(flag)).length / completed.length) * 1000) / 10 : 0;
    const prCard = chartCard("Pull request outcomes", caps().has("prs") ? `${n(prs.length)} pull requests` : reportPlatform(r) === "github" ? "Requires a GitHub sign-in" : "Requires Microsoft Entra sign-in",
      (el) => {
        C.segmented(el, prParts, { ariaLabel: "Pull requests by status", emptyText: "No pull request data" });
        if (completed.length) {
          el.append(h("div", { class: "flag-rates" }, [["self-approved", "Self-approved"], ["no-approval", "No approval"], ["policy-bypass", "Policy bypass"], ["rubber-stamp", "Merged < 5 min"]].map(([k, label]) =>
            h("div", { class: "flag-rate" }, h("div", { class: "stat-label" }, label), h("div", { class: "stat-value" }, rate(k) + "%"), h("div", { class: "stat-sub" }, "of completed PRs")))));
        }
      },
      { columns: ["Status", "Pull requests"], rows: prParts.map((p) => [p.label, p.value]) });

    put(root, 
      h("div", { class: "grid grid-main" }, anomalies, h("div", { class: "grid", style: { alignContent: "start" } }, sevCard, stCard)),
      activity,
      h("div", { class: "grid grid-2 section-gap" }, catCard, actorCard),
      h("div", { class: "grid grid-2 section-gap" }, branchCard, prCard),
    );
  }

  // ------------------------------------------------------------------ verdicts (Right / Wrong)
  function verdictControl(itemId, compact, scanId) {
    const sid = scanId || state.scanId;
    const v = (vOf(sid)[itemId] || {}).verdict || null;
    const wrap = h("div", { class: "verdict", role: "group", "aria-label": "Reviewer verdict", onclick: (e) => e.stopPropagation() });
    const mk = (val, label, ic, title) => h("button", {
      class: val, type: "button", "aria-pressed": String(v === val), title,
      onclick: (e) => {
        e.stopPropagation();
        const cur = (vOf(sid)[itemId] || {}).verdict || null;
        setVerdict(sid, itemId, cur === val ? null : val);
      },
    }, icon(ic), compact ? null : label);
    wrap.append(mk("right", "Right", "check", "Right — reviewer confirms this result"), mk("wrong", "Wrong", "x", "Wrong — reviewer disputes this result (false positive / needs rework)"));
    wrap.dataset.scan = sid;
    wrap.dataset.item = itemId;
    return wrap;
  }

  async function setVerdict(sid, itemId, verdict, note) {
    const store = vOf(sid);
    const prev = store[itemId] || {};
    const body = { verdict: verdict === undefined ? prev.verdict || null : verdict, note: note === undefined ? prev.note || null : note };
    try {
      await api(`/api/scans/${sid}/verdicts/${encodeURIComponent(itemId)}`, { method: "PUT", body: JSON.stringify(body) });
      if (!body.verdict && !body.note) delete store[itemId];
      else store[itemId] = { verdict: body.verdict, note: body.note, updated_at: new Date().toISOString() };
      document.querySelectorAll(`.verdict[data-scan="${CSS.escape(sid)}"][data-item="${CSS.escape(itemId)}"]`).forEach((el) => {
        el.querySelectorAll("button").forEach((b) => b.setAttribute("aria-pressed", String(b.classList.contains(body.verdict || "__"))));
      });
      updateReviewProgress();
      if (state.breport) batchVerdictChanged(sid, itemId);
      if (note === undefined) toast(body.verdict ? `Marked ${body.verdict === "right" ? "Right ✓" : "Wrong ✗"}` : "Verdict cleared");
    } catch (ex) { toast("Could not save: " + ex.message); }
  }

  function updateReviewProgress() {
    const el = document.getElementById("review-progress");
    if (!el || !state.report) return;
    const vs = vOf(state.scanId);
    const total = state.report.checklist.length;
    const done = state.report.checklist.filter((c) => vs[c.id] && vs[c.id].verdict).length;
    el.replaceChildren(h("span", {}, `Reviewed ${done} of ${total}`), h("div", { class: "bar" }, h("span", { style: { width: (total ? (done / total) * 100 : 0) + "%" } })));
  }

  // ------------------------------------------------------------------ checklist
  function seg(options, current, onPick) {
    return h("div", { class: "seg", role: "group" }, options.map(([val, label, count]) => h("button", {
      type: "button", "aria-pressed": String(current === val), onclick: () => onPick(val),
    }, label, count !== undefined ? h("span", { class: "n" }, n(count)) : null)));
  }
  function searchBox(value, placeholder, onInput) {
    const inp = h("input", { type: "search", value: value || "", placeholder, "aria-label": placeholder });
    let timer = null;
    inp.addEventListener("input", () => { clearTimeout(timer); timer = setTimeout(() => onInput(inp.value), 160); });
    return h("label", { class: "search" }, icon("search"), inp);
  }

  function renderChecklistTab(root, r) {
    const f = state.f;
    const items = r.checklist;
    const st = counts(items, "status");
    const unreviewed = items.filter((c) => !(vOf(state.scanId)[c.id] && vOf(state.scanId)[c.id].verdict)).length;
    const list = h("div", {});
    const draw = () => {
      const q = (f.cq || "").toLowerCase();
      const pick = items.filter((c) => {
        if (f.cst === "unreviewed") { if (vOf(state.scanId)[c.id] && vOf(state.scanId)[c.id].verdict) return false; }
        else if (f.cst && f.cst !== "all" && c.status !== f.cst) return false;
        return !q || (c.id + " " + c.title + " " + c.summary + " " + c.category).toLowerCase().includes(q);
      });
      put(list, ...checklistGroups(pick));
      if (!pick.length) list.append(h("div", { class: "card empty" }, "No checklist items match."));
    };
    put(root, 
      h("div", { class: "toolbar" },
        seg([["all", "All", items.length], ["fail", "Failed", st.fail || 0], ["warn", "Warnings", st.warn || 0], ["pass", "Passed", st.pass || 0], ["na", "N/A", st.na || 0], ["unreviewed", "Unreviewed", unreviewed]],
          f.cst || "all", (v) => { f.cst = v; renderReport(); }),
        searchBox(f.cq, "Search checks", (v) => { f.cq = v; draw(); }),
        h("span", { class: "spacer" }),
        h("div", { class: "review-progress", id: "review-progress" }),
      ),
      h("p", { class: "muted", style: { margin: "0 0 4px", fontSize: "12.5px" } }, "Review each result: ", h("b", {}, "✓ Right"), " confirms it, ", h("b", {}, "✗ Wrong"), " disputes it (false positive or needs rework). Verdicts and notes are saved with the scan and included in the CSV export."),
      list,
    );
    draw();
    updateReviewProgress();
  }

  function checklistGroups(items) {
    const groups = [];
    const byCat = new Map();
    items.forEach((c) => { if (!byCat.has(c.category)) byCat.set(c.category, []); byCat.get(c.category).push(c); });
    for (const [cat, list] of byCat) {
      const fails = list.filter((c) => c.status === "fail").length;
      groups.push(h("div", { class: "group-head" }, cat, h("span", { class: "line" }), fails ? `${fails} failed` : `${list.length} checks`));
      groups.push(h("div", { class: "card" }, list.map(checkItem)));
    }
    return groups;
  }

  function checkItem(c) {
    const open = state.open.has(c.id);
    const wrap = h("div", { class: "check" + (open ? " open" : "") });
    const row = h("div", {
      class: "check-row", tabindex: "0", role: "button", "aria-expanded": String(open),
      onclick: () => { if (state.open.has(c.id)) state.open.delete(c.id); else state.open.add(c.id); wrap.replaceWith(checkItem(c)); },
      onkeydown: (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); e.currentTarget.click(); } },
    },
      statusBadge(c.status),
      h("span", { class: "kbd-id" }, c.id),
      h("div", {}, h("div", { class: "check-title" }, icon("chevRight", "chev"), c.title), h("div", { class: "check-summary" }, c.summary)),
      h("span", { class: "count-pill" }, c.total_findings ? [sevBadge(c.severity), " ", n(c.total_findings)] : ""),
      verdictControl(c.id, false),
    );
    wrap.append(row);
    if (open) {
      const fs = c.finding_ids.map((id) => state.byId[id]).filter(Boolean);
      const note = h("textarea", { class: "note", placeholder: "Reviewer note (saved automatically)", "aria-label": "Reviewer note" });
      note.value = (vOf(state.scanId)[c.id] || {}).note || "";
      note.addEventListener("change", () => setVerdict(state.scanId, c.id, undefined, note.value.trim() || null).then(() => toast("Note saved")));
      wrap.append(h("div", { class: "check-detail" },
        h("div", { class: "detail-grid" },
          h("div", { class: "callout" }, h("h4", {}, "What is checked"), c.description, c.requires && c.requires.length && c.status === "na" ? h("div", { class: "faint", style: { marginTop: "6px" } }, "Requires: " + c.requires.join(", ")) : null),
          h("div", { class: "callout rec" }, h("h4", {}, "Recommendation"), c.recommendation)),
        fs.length ? h("ul", { class: "mini-findings" }, fs.slice(0, 8).map((f) => h("li", { onclick: () => openFinding(f.id), tabindex: "0", onkeydown: (e) => { if (e.key === "Enter") openFinding(f.id); } },
          sevBadge(f.severity), h("span", { class: "grow" }, f.title), h("span", { class: "faint mono" }, (f.location || "").slice(0, 48)), icon("chevRight"))),
          c.total_findings > 8 ? h("li", { onclick: () => { state.f.fcheck = c.id; state.tab = "findings"; renderReport(); } }, h("span", { class: "grow muted" }, `View all ${n(c.total_findings)} findings`), icon("arrowRight")) : null) : null,
        note,
      ));
    }
    return wrap;
  }

  // ------------------------------------------------------------------ findings
  function renderFindingsTab(root, r) {
    const f = state.f;
    const all = r.findings;
    const sc = counts(all, "severity");
    const cats = [...new Set(all.map((x) => x.category))].sort();
    const body = h("div", { class: "card" });
    const draw = () => {
      const q = (f.fq || "").toLowerCase();
      const pick = all.filter((x) => (!f.fsev || f.fsev === "all" || x.severity === f.fsev) && (!f.fcat || x.category === f.fcat) && (!f.fcheck || x.check_id === f.fcheck)
        && (!q || (x.title + " " + x.description + " " + x.location + " " + (x.actor || "") + " " + x.check_id).toLowerCase().includes(q)));
      const shown = pick.slice(0, 500);
      put(body, pick.length ? h("div", { class: "table-wrap" }, h("table", { class: "data" },
        h("thead", {}, h("tr", {}, h("th", {}, "Severity"), h("th", {}, "Finding"), h("th", {}, "Check"), h("th", {}, "Location"), h("th", {}, "Actor"), h("th", {}, "When"), h("th", {}, "Verdict"))),
        h("tbody", {}, shown.map((x) => h("tr", { class: "clickable", onclick: () => openFinding(x.id) },
          h("td", {}, sevBadge(x.severity)),
          h("td", {}, h("div", { class: "cell-title" }, x.title), h("div", { class: "cell-sub" }, x.description.slice(0, 180))),
          h("td", { class: "kbd-id nowrap" }, x.check_id),
          h("td", { class: "mono", style: { maxWidth: "260px", wordBreak: "break-all" } }, (x.location || "").slice(0, 90)),
          h("td", { class: "nowrap" }, x.actor || "—"),
          h("td", { class: "muted" }, when(x.when)),
          h("td", {}, verdictControl(x.id, true)),
        ))),
      )) : h("div", { class: "empty" }, icon("shieldCheck"), "No findings match the filters."),
      pick.length > shown.length ? h("div", { class: "empty" }, `Showing ${shown.length} of ${n(pick.length)} — refine the filters or download the JSON report.`) : null);
    };
    const catSel = h("select", { class: "select", "aria-label": "Category", onchange: (e) => { f.fcat = e.target.value || null; draw(); } },
      h("option", { value: "" }, "All categories"), cats.map((c) => h("option", { value: c, selected: f.fcat === c }, c)));
    put(root, 
      h("div", { class: "toolbar" },
        seg([["all", "All", all.length], ...SEVS.map((s) => [s, SEV_LABEL[s], sc[s] || 0])], f.fsev || "all", (v) => { f.fsev = v; renderReport(); }),
        catSel,
        f.fcheck ? h("button", { class: "btn sm", onclick: () => { f.fcheck = null; renderReport(); } }, "Check: " + f.fcheck, icon("x")) : null,
        searchBox(f.fq, "Search findings, files, people", (v) => { f.fq = v; draw(); }),
      ),
      body,
    );
    draw();
  }

  // ------------------------------------------------------------------ branches
  function renderBranchesTab(root, r) {
    const f = state.f;
    const rows = r.branches.map((b) => ({
      name: b.name, kind: b.kind, status: b.status, time: b.last_commit_time, who: b.creator || b.last_author,
      detail: b.ahead !== null && b.ahead !== undefined ? `+${b.ahead} / −${b.behind ?? "?"}` : "—", prs: b.pr_ids.length ? b.pr_ids.map((x) => prLabel(r, x)).join(", ") : "—",
      sub: b.creator && b.last_author && b.creator !== b.last_author ? `created by ${b.creator}` : b.created_at ? `created ${rel(b.created_at)}` : "",
    })).concat(r.deleted_branches.map((d) => ({
      name: d.name, kind: d.kind, status: "deleted", time: d.deleted_at, who: d.deleted_by || "—",
      detail: d.source === "push-log" ? (d.merged ? "merged" : "NOT merged") + (d.via_pr ? ` · on PR ${prLabel(r, d.via_pr)} completion` : "") + (d.lifetime_hours !== null && d.lifetime_hours !== undefined ? ` · lived ${d.lifetime_hours < 48 ? d.lifetime_hours.toFixed(1) + " h" : Math.round(d.lifetime_hours / 24) + " d"}` : "")
        : "inferred from " + d.source.replace("-", " "),
      prs: d.pr_ids && d.pr_ids.length ? d.pr_ids.map((x) => prLabel(r, x)).join(", ") : "—",
      sub: d.created_by ? `created by ${d.created_by}` : "", anomalous: d.source === "push-log" && !d.merged && !d.via_pr,
    })));
    const c = {
      all: rows.length, feature: rows.filter((x) => ["feature", "bugfix", "hotfix"].includes(x.kind)).length,
      active: rows.filter((x) => x.status === "active" || x.status === "default").length, stale: rows.filter((x) => x.status === "stale").length,
      merged: rows.filter((x) => x.status === "merged").length, deleted: rows.filter((x) => x.status === "deleted").length,
    };
    const body = h("div", { class: "card" });
    const draw = () => {
      const q = (f.bq || "").toLowerCase();
      const v = f.bv || "all";
      const pick = rows.filter((x) => (v === "all" || (v === "feature" ? ["feature", "bugfix", "hotfix"].includes(x.kind) : v === "active" ? ["active", "default"].includes(x.status) : x.status === v))
        && (!q || (x.name + " " + (x.who || "")).toLowerCase().includes(q)));
      put(body, pick.length ? h("div", { class: "table-wrap" }, h("table", { class: "data" },
        h("thead", {}, h("tr", {}, h("th", {}, "Branch"), h("th", {}, "Type"), h("th", {}, "Status"), h("th", {}, "Last activity"), h("th", {}, "Owner / actor"), h("th", {}, "Ahead / behind · lifecycle"), h("th", {}, "PRs"))),
        h("tbody", {}, pick.slice(0, 1000).map((x) => h("tr", {},
          h("td", {}, h("div", { class: "cell-title mono" }, x.name, /[^ -~]/.test(x.name) ? [" ", h("span", { class: "tag warn", title: "Contains non-ASCII or invisible characters: " + [...x.name].filter((ch) => !/[ -~]/.test(ch)).map((ch) => "U+" + ch.codePointAt(0).toString(16).toUpperCase().padStart(4, "0")).join(" ") }, "look-alike")] : null), x.sub ? h("div", { class: "cell-sub" }, x.sub) : null),
          h("td", {}, h("span", { class: "tag" }, x.kind)),
          h("td", {}, h("span", { class: "tag" + (x.anomalous || x.status === "stale" ? " warn" : "") }, x.status)),
          h("td", { class: "muted" }, when(x.time)),
          h("td", { class: "nowrap" }, x.who || "—"),
          h("td", { class: x.anomalous ? "" : "muted" }, x.detail),
          h("td", { class: "mono" }, x.prs),
        ))))) : h("div", { class: "empty" }, "No branches match."));
    };
    put(root, 
      h("div", { class: "toolbar" },
        seg([["all", "All", c.all], ["feature", "Feature/fix", c.feature], ["active", "Active", c.active], ["stale", "Stale", c.stale], ["merged", "Merged", c.merged], ["deleted", "Deleted", c.deleted]], f.bv || "all", (v) => { f.bv = v; renderReport(); }),
        searchBox(f.bq, "Search branches or people", (v) => { f.bq = v; draw(); }),
      ),
      caps().has("pushes") ? null : h("div", { class: "banner" }, icon("info"), h("div", {}, `Deleted branches are inferred from merge history. Sign in ${reportPlatform(r) === "github" ? "to GitHub" : "with Microsoft"} to read the authoritative push log: who deleted which branch, when, and whether it was merged.`)),
      body,
    );
    draw();
  }

  // ------------------------------------------------------------------ pull requests
  function renderPRTab(root, r) {
    const f = state.f;
    const prs = r.pull_requests;
    if (!caps().has("prs")) {
      const gh = reportPlatform(r) === "github";
      put(root, h("div", { class: "card empty" }, icon("pr"), h("div", {}, h("b", {}, `Pull request data needs the ${apiName(r)} API.`),
        h("p", {}, gh ? "Sign in to GitHub (gh auth login, or Sign in with GitHub) and re-scan to track every pull request, review and comment."
          : "Sign in with Microsoft and re-scan to track every pull request, reviewer vote and completion option."))));
      return;
    }
    const ghPRs = reportPlatform(r) === "github";
    const sc = counts(prs, "status");
    const flagged = prs.filter((p) => p.flags.length).length;
    const body = h("div", { class: "card" });
    const VOTE = ghPRs ? { 10: "approved", 0: "commented or review requested", "-10": "changes requested" }
      : { 10: "approved", 5: "approved w/ suggestions", 0: "no vote", "-5": "waiting", "-10": "rejected" };
    const draw = () => {
      const q = (f.pq || "").toLowerCase();
      const v = f.pv || "all";
      const pick = prs.filter((p) => (v === "all" || (v === "flagged" ? p.flags.length : p.status === v)) && (!q || (p.id + " " + p.title + " " + (p.author || "") + " " + p.source).toLowerCase().includes(q)));
      put(body, pick.length ? h("div", { class: "table-wrap" }, h("table", { class: "data" },
        h("thead", {}, h("tr", {}, h("th", {}, "Pull request"), h("th", {}, "Status"), h("th", {}, "Author"), h("th", {}, "Source → target"), h("th", {}, "Reviews"), h("th", {}, "Completed by"), h("th", {}, "Flags"), h("th", {}, "Created"))),
        h("tbody", {}, pick.slice(0, 1000).map((p) => h("tr", {},
          h("td", {}, h("div", { class: "cell-title" }, h("span", { class: "kbd-id" }, prLabel(r, p.id)), " ", p.title), p.url ? h("div", { class: "cell-sub" }, h("a", { href: p.url, target: "_blank", rel: "noopener noreferrer" }, `Open in ${apiName(r)} `, icon("external"))) : null),
          h("td", {}, h("span", { class: "tag" }, p.status)),
          h("td", { class: "nowrap" }, p.author || "—"),
          h("td", { class: "mono", style: { fontSize: "12px" } }, p.source, " → ", p.target),
          h("td", { title: p.reviewers.map((x) => `${x.name}: ${VOTE[x.vote] || x.vote}`).join("\n") || "No reviewers" }, h("span", { class: "nowrap" }, icon("check"), " ", String(p.approvals), p.rejections ? ["  ", icon("x"), " ", String(p.rejections)] : null)),
          h("td", { class: "nowrap" }, p.closed_by || "—"),
          h("td", {}, p.flags.length ? h("div", { class: "tags", style: { marginTop: 0 } }, p.flags.map((fl) => h("span", { class: "tag warn" }, fl))) : h("span", { class: "faint" }, "—")),
          h("td", { class: "muted" }, when(p.created)),
        ))))) : h("div", { class: "empty" }, "No pull requests match."));
    };
    put(root, 
      h("div", { class: "toolbar" },
        seg([["all", "All", prs.length], ["active", "Active", sc.active || 0], ["completed", "Completed", sc.completed || 0], ["abandoned", "Abandoned", sc.abandoned || 0], ["flagged", "Flagged", flagged]], f.pv || "all", (v) => { f.pv = v; renderReport(); }),
        searchBox(f.pq, "Search pull requests", (v) => { f.pq = v; draw(); }),
      ),
      body,
    );
    draw();
  }

  // ------------------------------------------------------------------ push log
  function renderPushTab(root, r) {
    const f = state.f;
    const ev = r.ref_events;
    if (!caps().has("pushes")) {
      put(root, h("div", { class: "card empty" }, icon("push"), h("div", {}, h("b", {}, `The push log needs the ${apiName(r)} API.`),
        h("p", {}, reportPlatform(r) === "github"
          ? "After signing in to GitHub, every branch creation, push, deletion and force push in the repository's activity log is replayed with who and when."
          : "After Microsoft sign-in, every branch/tag creation, update, deletion and force push is replayed with who and when."))));
      return;
    }
    const LABEL = { create: "created", delete: "deleted", update: "updated", force: "force-pushed" };
    const isTag = (e) => e.ref.startsWith("refs/tags/");
    const body = h("div", { class: "card" });
    const draw = () => {
      const q = (f.uq || "").toLowerCase();
      const v = f.uv || "all";
      const pick = ev.filter((e) => (v === "all" || (v === "tags" ? isTag(e) : !isTag(e) && e.kind === v)) && (!q || (e.ref + " " + (e.actor || "")).toLowerCase().includes(q)));
      put(body, pick.length ? h("div", { class: "table-wrap" }, h("table", { class: "data" },
        h("thead", {}, h("tr", {}, h("th", {}, "Time"), h("th", {}, "Event"), h("th", {}, "Ref"), h("th", {}, "Actor"), h("th", {}, "Old → new"), h("th", { class: "num" }, "Push"))),
        h("tbody", {}, pick.slice(0, 1500).map((e) => h("tr", {},
          h("td", { class: "muted nowrap" }, fmtDate(e.time)),
          h("td", {}, h("span", { class: "tag" + (e.kind === "force" || e.kind === "delete" ? " warn" : "") }, (isTag(e) ? "tag " : "") + (LABEL[e.kind] || e.kind))),
          h("td", { class: "mono" }, e.ref.replace(/^refs\/(heads|tags)\//, "")),
          h("td", { class: "nowrap" }, e.actor || "—"),
          h("td", { class: "mono faint nowrap" }, e.old, " → ", e.new),
          h("td", { class: "num faint" }, e.push_id ?? "—"),
        ))))) : h("div", { class: "empty" }, "No events match."));
    };
    const c = (k) => ev.filter((e) => !isTag(e) && e.kind === k).length;
    put(root, 
      h("div", { class: "toolbar" },
        seg([["all", "All", ev.length], ["create", "Created", c("create")], ["delete", "Deleted", c("delete")], ["force", "Force pushes", c("force")], ["update", "Updates", c("update")], ["tags", "Tags", ev.filter(isTag).length]], f.uv || "all", (v) => { f.uv = v; renderReport(); }),
        searchBox(f.uq, "Search refs or people", (v) => { f.uq = v; draw(); }),
      ),
      body,
    );
    draw();
  }

  // ------------------------------------------------------------------ threat pack
  function renderThreatTab(root, r) {
    const pack = r.threat_packs[0];
    const items = r.checklist.filter((c) => c.threat === pack.id);
    const failing = items.filter((c) => c.status === "fail").length;
    put(root, 
      h("div", { class: "card pack-hero" },
        h("div", {},
          h("div", { class: "eyebrow" }, "Threat pack"),
          h("h2", {}, pack.name, h("span", { class: "muted", style: { fontWeight: 450, fontSize: "15px", marginLeft: "10px" } }, pack.tagline)),
          h("p", {}, pack.description),
          pack.techniques.length ? h("div", { class: "tags" }, pack.techniques.map((t) => h("span", { class: "tag mitre" }, t))) : null,
          h("div", { class: "faint", style: { marginTop: "10px", fontSize: "12px" } }, pack.references.join(" · ")),
        ),
        h("div", { class: "pack-stats" },
          h("div", { class: "stat" }, h("span", { class: "stat-label" }, "Findings"), h("span", { class: "stat-value" }, n(pack.findings))),
          h("div", { class: "stat" }, h("span", { class: "stat-label" }, "Checks failing"), h("span", { class: "stat-value" }, `${failing}/${items.length}`)),
        ),
      ),
      ...checklistGroups(items),
    );
  }

  // ================================================================== consolidated report (several repositories)
  async function loadBatch(id) {
    let b;
    try { b = await api("/api/batches/" + id); } catch (ex) {
      if (state.batchId !== id) return;
      put(app, h("div", { class: "card progress-card" }, h("h2", {}, "Consolidated report not found"), h("p", { class: "muted" }, ex.message), h("a", { class: "btn", href: "#/" }, "Back")));
      return;
    }
    if (state.batchId !== id) return;
    const finished = b.status === "done" || b.status === "failed";
    const prev = state.batch && state.batch.id === id ? state.batch : null;
    const changed = !state.breport || !prev || prev.done + prev.failed !== b.done + b.failed;
    state.batch = b;
    if (finished || state.bpartial) {
      if (changed) {
        let rep;
        try { rep = await api(`/api/batches/${id}/report`); } catch (ex) { toast(ex.message); return; }
        if (state.batchId !== id) return;
        setBatchReport(rep);
        if (!document.getElementById("drawer").classList.contains("open")) renderBatch(); else state.bdirty = true;
      } else if (state.breport) {
        paintBatchLive();
      }
      if (!finished) state.poll = setTimeout(() => loadBatch(id), 2500);
      return;
    }
    renderBatchProgress(b);
    state.poll = setTimeout(() => loadBatch(id), 1200);
  }

  function setBatchReport(rep) {
    state.breport = rep;
    Object.entries(rep.verdicts || {}).forEach(([sid, v]) => { state.vmap[sid] = v; });
    state.bkeys = Object.fromEntries(rep.findings.map((f) => [f.key, f]));
    state.bchecks = Object.fromEntries(rep.checks.map((c) => [c.id, c]));
    state.brepos = Object.fromEntries(rep.repos.map((r) => [r.scan_id, r]));
  }

  const doneRepos = () => state.breport.repos.filter((r) => r.status === "done" && r.score !== undefined);

  function renderBatchProgress(b) {
    document.title = `Scanning ${b.total} repositories · DDF-Paw`;
    const pct = Math.round((b.progress || 0) * 100);
    const secs = Math.max(0, Math.round((Date.now() - new Date(b.created_at).getTime()) / 1000));
    put(app, h("div", { class: "card progress-card wide" },
      h("div", { class: "progress-title" }, h("div", { class: "cap-icon" }, icon("layers")),
        h("div", {}, h("h2", {}, `Scanning ${b.total} repositories`), h("div", { class: "muted" }, b.name))),
      h("div", { class: "bar", role: "progressbar", "aria-valuenow": String(pct), "aria-valuemin": "0", "aria-valuemax": "100", "aria-label": "Overall progress" }, h("span", { style: { width: pct + "%" } })),
      h("div", { class: "progress-meta" }, h("span", {}, `${b.done} done · ${b.running} running · ${b.queued} queued` + (b.failed ? ` · ${b.failed} failed` : "")), h("span", { class: "num" }, `${pct}% · ${secs}s`)),
      h("ul", { class: "batch-rows" }, b.scans.map((s) => {
        const name = (s.display_name || s.url).split("/");
        const p = s.status === "done" || s.status === "failed" ? 100 : Math.round((s.progress || 0) * 100);
        return h("li", { class: "batch-row " + s.status },
          h("div", { class: "batch-name" }, h("div", { class: "cell-title" }, name[name.length - 1]), h("div", { class: "cell-sub" }, name.slice(0, -1).join(" / "))),
          h("div", { class: "batch-state" },
            h("div", { class: "bar slim" }, h("span", { style: { width: p + "%" } })),
            h("div", { class: "cell-sub" }, s.status === "failed" ? (s.error || "Failed").slice(0, 160) : s.status === "queued" ? "Waiting for a worker" : s.message || "")),
          h("div", { class: "batch-result" }, s.status === "done" && s.grade
            ? h("a", { href: "#/scan/" + s.id, class: "nowrap", title: "Open this repository's report" }, h("span", { class: "grade " + s.grade }, s.grade), " ", h("span", { class: "num" }, String(s.score)))
            : runStatus(s)));
      })),
      h("div", { style: { display: "flex", gap: "8px", marginTop: "18px", flexWrap: "wrap" } },
        h("a", { class: "btn", href: "#/" }, "Back"),
        h("button", { class: "btn primary", disabled: !b.done, onclick: () => { state.bpartial = true; stopPoll(); loadBatch(b.id); } }, icon("chart"), b.done ? `View results so far (${b.done} of ${b.total})` : "Results appear as repositories finish")),
    ));
  }

  // Updates that must not rebuild the page (they would close menus or lose scroll position).
  function paintBatchLive() {
    const el = document.getElementById("batch-live");
    const b = state.batch;
    if (!el || !b) return;
    put(el, icon("clock"), h("span", {}, `${b.done + b.failed} of ${b.total} repositories finished — results update automatically`), h("div", { class: "bar slim" }, h("span", { style: { width: Math.round(b.progress * 100) + "%" } })));
  }

  function batchReview() {
    const R = state.breport;
    let items = 0, reviewed = 0, right = 0, wrong = 0, notes = 0;
    doneRepos().forEach((r) => {
      const v = vOf(r.scan_id);
      items += R.checks.filter((c) => c.cells[r.scan_id]).length;
      reviewed += R.checks.filter((c) => c.cells[r.scan_id] && v[c.id] && v[c.id].verdict).length;
      Object.values(v).forEach((x) => { if (x.verdict === "right") right += 1; if (x.verdict === "wrong") wrong += 1; if (x.note) notes += 1; });
    });
    return { items, reviewed, right, wrong, notes };
  }

  function batchVerdictChanged(sid, itemId) {
    const rv = batchReview();
    const tile = document.getElementById("batch-review");
    if (tile) put(tile, ...reviewTile(rv));
    document.querySelectorAll(`.mcell[data-scan="${CSS.escape(sid)}"][data-item="${CSS.escape(itemId)}"]`).forEach((cell) => paintMark(cell, sid, itemId));
    if (state.btab === "notes" || state.btab === "repos") state.bdirty = true;
    if (!document.getElementById("drawer").classList.contains("open") && state.bdirty) { state.bdirty = false; renderBatch(); }
  }

  function reviewTile(rv) {
    return [
      h("span", { class: "stat-label" }, icon("policy"), "Reviewer progress"),
      h("span", { class: "stat-value" }, `${n(rv.reviewed)}`, h("span", { class: "stat-of" }, ` / ${n(rv.items)}`)),
      h("div", { class: "bar slim" }, h("span", { style: { width: (rv.items ? (rv.reviewed / rv.items) * 100 : 0) + "%" } })),
      h("span", { class: "stat-sub" }, `${n(rv.right)} right · ${n(rv.wrong)} wrong · ${n(rv.notes)} notes`),
    ];
  }

  function renderBatch() {
    const R = state.breport;
    if (!R) return;
    renderTopbar();
    document.title = `${R.batch.name} · DDF-Paw`;
    const sevCount = R.findings.filter((f) => f.severity !== "info").length;
    const tabs = [
      ["overview", "Overview", null, "chart"],
      ["repos", "Repositories", R.repos.length, "git"],
      ["matrix", "Checks matrix", R.checks.length, "grid"],
      ["anomalies", "Anomalies", sevCount, "alert"],
      ["threats", R.threat_packs.length === 1 ? R.threat_packs[0].name : "Threats", R.threat_packs.reduce((a, p) => a + p.findings, 0), "target"],
      ["notes", "Collective notes", collectNotes().length, "note"],
    ];
    if (!tabs.some(([k]) => k === state.btab)) state.btab = "overview";
    const tabBar = h("div", { class: "tabs", role: "tablist" }, tabs.map(([key, label, count, ic]) => h("button", {
      class: "tab" + (key === "threats" ? " threat" : ""), role: "tab", "aria-selected": String(state.btab === key),
      onclick: () => { state.btab = key; history.replaceState(null, "", `#/batch/${state.batchId}/${key}`); renderBatch(); },
    }, icon(ic), label, count !== null ? h("span", { class: "count" }, n(count)) : null)));
    const content = h("div", {});
    put(app, batchHeader(R), batchBanners(R), batchSummary(R), tabBar, content);
    ({ overview: batchOverview, repos: batchRepos, matrix: batchMatrix, anomalies: batchAnomalies, threats: batchThreats, notes: batchNotes })[state.btab](content, R);
    paintBatchLive();
  }

  function batchHeader(R) {
    const b = R.batch;
    const projects = [...new Set(R.repos.map((r) => r.project).filter(Boolean))];
    const demo = b.org === "acme-demo";
    return h("div", { class: "report-head" },
      h("div", {},
        h("div", { class: "crumbs" }, h("a", { href: "#/" }, "Scans"), icon("chevRight"), "Consolidated report", b.org ? [icon("chevRight"), b.org] : null),
        h("h1", { class: "report-title" }, icon("layers"), b.name),
        h("div", { class: "meta-row" },
          b.org ? h("span", { class: "tag" }, icon("building"), b.org, demo ? " (fictitious demo)" : "") : null,
          h("span", { class: "tag" }, icon("git"), `${R.repos.length} repositories`),
          scanModeTag(R.scan),
          projects.length ? h("span", { class: "tag" }, icon("layers"), `${projects.length} project${projects.length === 1 ? "" : "s"}: ${projects.slice(0, 4).join(", ")}${projects.length > 4 ? "…" : ""}`) : null,
          h("span", {}, "Started ", when(b.created_at)),
        ),
      ),
      h("div", { class: "actions" },
        h("a", { class: "btn", href: `/api/batches/${state.batchId}/checklist.csv` }, icon("download"), "Checklist & notes CSV"),
        h("a", { class: "btn", href: `/api/batches/${state.batchId}/report.json` }, icon("download"), "Report JSON"),
        b.org && b.status !== "running" && b.status !== "queued" ? h("button", { class: "btn primary", onclick: rescanBatch }, icon("refresh"), "Re-scan all") : null,
      ),
    );
  }

  async function rescanBatch() {
    const R = state.breport;
    const gh = R.repos.length > 0 && R.repos.every((r) => isGitHubUrl(r.url));
    const repos = gh ? R.repos.map((r) => ({ name: r.name })) : R.repos.filter((r) => r.project).map((r) => ({ project: r.project, name: r.name }));
    if (!repos.length || !confirm(`Start a new scan of ${repos.length} repositories? This report and its notes are kept.`)) return;
    try {
      const res = await api("/api/batches", { method: "POST", body: JSON.stringify({ ...(gh ? { platform: "github" } : {}), org: R.batch.org, repos, ...scanBodyFrom(R.scan) }) });
      state.btab = "overview";
      location.hash = "#/batch/" + res.id;
    } catch (ex) { toast(ex.message); }
  }

  function batchBanners(R) {
    const failed = R.repos.filter((r) => r.status === "failed");
    const pending = R.repos.filter((r) => r.status === "queued" || r.status === "running");
    const gaps = doneRepos().filter((r) => r.gaps && r.gaps.length);
    return [
      pending.length ? h("div", { class: "banner live", id: "batch-live" }) : null,
      failed.length ? h("div", { class: "banner error" }, icon("alert"), h("div", {}, h("b", {}, `${failed.length} repositor${failed.length === 1 ? "y" : "ies"} could not be scanned`),
        h("ul", {}, failed.map((r) => h("li", {}, h("b", {}, r.name), ": ", (r.error || "unknown error").slice(0, 220)))))) : null,
      gaps.length ? h("details", { class: "banner" }, h("summary", {}, icon("info"), h("b", {}, "Coverage notes"), ` — ${gaps.length} repositor${gaps.length === 1 ? "y has" : "ies have"} partial coverage`),
        h("ul", {}, gaps.flatMap((r) => r.gaps.map((g) => h("li", {}, h("b", {}, r.name), ": ", g))))) : null,
    ];
  }

  function batchSummary(R) {
    const sc = R.score;
    const t = R.totals;
    const done = doneRepos();
    const scoreColor = sc.avg === null ? C.cssVar("--sev-info") : sc.avg >= 75 ? C.cssVar("--good") : sc.avg >= 50 ? C.cssVar("--sev-medium") : C.cssVar("--sev-critical");
    const worst = sc.worst ? state.brepos[sc.worst] : null;
    const grades = Object.entries(sc.grades || {}).sort().map(([g, k]) => `${k}×${g}`).join(" · ");
    return h("div", { class: "summary" },
      h("div", { class: "card hero-tile" },
        h("div", { class: "hero-label" }, icon("shieldCheck"), "Average posture score"),
        h("div", { class: "hero-figure" }, h("span", { class: "value" }, sc.avg === null ? "—" : String(sc.avg)), h("span", { class: "unit" }, "/100"), sc.grade ? h("span", { class: "grade " + sc.grade, title: "Grade of the average" }, sc.grade) : null),
        h("div", { class: "meter", style: { background: "var(--surface-3)" }, role: "img", "aria-label": `Average score ${sc.avg} of 100` },
          h("span", { style: { flex: "0 0 " + Math.max(2, sc.avg || 0) + "%", background: scoreColor, borderRadius: "999px" } })),
        h("div", { class: "hero-foot" }, worst ? [`Range ${sc.min}–${sc.max} · weakest `, h("a", { href: "#/scan/" + worst.scan_id }, worst.name)] : "No finished repositories yet"),
      ),
      h("div", { class: "card sev-tiles span-2" }, ["critical", "high", "medium", "low"].map((sv) => h("div", {
        class: "sev-tile " + sv, tabindex: "0", role: "button", "aria-label": `${SEV_LABEL[sv]} findings across repositories: ${t[sv]}`,
        onclick: () => { state.bf.sev = sv; state.btab = "anomalies"; renderBatch(); },
        onkeydown: (e) => { if (e.key === "Enter") e.currentTarget.click(); },
      }, h("span", { class: "stat-label" }, icon(SEV_ICON[sv]), SEV_LABEL[sv]), h("span", { class: "stat-value" }, n(t[sv]))))),
      h("div", { class: "card stat" }, h("span", { class: "stat-label" }, icon("git"), "Repositories"), h("span", { class: "stat-value" }, n(done.length), h("span", { class: "stat-of" }, ` / ${n(R.repos.length)}`)),
        h("span", { class: "stat-sub" }, grades || "—")),
      h("div", { class: "card stat", id: "batch-review" }, reviewTile(batchReview())),
    );
  }

  function repoChip(name, sid) {
    return h("a", { class: "tag repo-tag", href: "#/scan/" + sid, title: "Open this repository's report", onclick: (e) => e.stopPropagation() }, icon("git"), name);
  }

  function openBatchFinding(f) {
    const check = state.bchecks[f.check_id];
    showFinding(f, {
      scanId: f.scan_id, repo: f.repo, check: check ? { id: check.id, title: check.title, recommendation: check.recommendation } : null,
      onCheck: check ? () => showCheckCell(check.id, f.scan_id) : null,
    });
  }

  // ------------------------------------------------------------------ overview
  function batchOverview(root, R) {
    const done = doneRepos();
    const top = R.top_anomalies.map((k) => state.bkeys[k]).filter(Boolean);
    const anomalies = h("div", { class: "card" },
      h("div", { class: "card-head" }, h("div", {}, h("h3", { class: "card-title" }, "Top anomalies across repositories"), h("p", { class: "card-sub" }, "Most severe findings from every repository, at most three each")),
        h("button", { class: "chart-toggle", onclick: () => { state.btab = "anomalies"; renderBatch(); } }, "All anomalies", icon("arrowRight"))),
      h("div", { style: { marginTop: "12px" } }, top.length ? h("ol", { class: "anomalies" }, top.map((f, i) => h("li", {
        class: "anomaly", tabindex: "0", onclick: () => openBatchFinding(f), onkeydown: (e) => { if (e.key === "Enter") openBatchFinding(f); },
      }, h("span", { class: "rank" }, String(i + 1).padStart(2, "0")),
        h("div", {}, h("div", { class: "a-title" }, sevBadge(f.severity), f.title), h("div", { class: "a-desc" }, f.description),
          h("div", { class: "a-meta" }, repoChip(f.repo, f.scan_id), h("span", { class: "kbd-id" }, f.check_id), f.actor ? h("span", {}, icon("user"), f.actor) : null, f.when ? h("span", {}, icon("clock"), when(f.when)) : null,
            f.threat ? h("span", {}, icon("target"), "WFX Loot") : null)),
        verdictControl(f.id, true, f.scan_id),
      ))) : h("div", { class: "empty" }, icon("shieldCheck"), "No anomalies found.")));

    const byScore = done.slice().sort((a, b) => a.score - b.score);
    const postureCard = chartCard("Posture by repository", "Score out of 100, weakest first",
      (el) => C.hbars(el, byScore.map((r) => ({ label: r.name, value: r.score, sid: r.scan_id })), { labelWidth: 140, seriesLabel: "score", color: C.cssVar("--s1"), ariaLabel: "Posture score by repository", onClick: (it) => { location.hash = "#/scan/" + it.sid; } }),
      { columns: ["Repository", "Score", "Grade"], rows: byScore.map((r) => [r.name, r.score, r.grade]) });

    const cells = { fail: 0, warn: 0, pass: 0, na: 0 };
    R.checks.forEach((c) => Object.values(c.cells).forEach((x) => { cells[x.status] = (cells[x.status] || 0) + 1; }));
    const stParts = [
      { label: "Failed", value: cells.fail, color: C.cssVar("--sev-critical") },
      { label: "Warnings", value: cells.warn, color: C.cssVar("--sev-medium"), ink: "#0b0b0b" },
      { label: "Passed", value: cells.pass, color: C.cssVar("--good") },
      { label: "Not evaluated", value: cells.na, color: C.cssVar("--sev-info") },
    ];
    const resultsCard = chartCard("Check results across repositories", `${n(R.checks.length)} checks × ${n(done.length)} repositories`,
      (el) => C.segmented(el, stParts, { inside: "value", ariaLabel: "Check results across repositories" }),
      { columns: ["Result", "Check results"], rows: stParts.map((p) => [p.label, p.value]) });

    const stackKeys = ["critical", "high", "medium", "low"].map((k) => ({ key: k, label: SEV_LABEL[k], color: sevColor(k) }));
    const byFindings = done.slice().sort((a, b) => sum4(b.totals) - sum4(a.totals));
    const findingsCard = chartCard("Findings by repository", "Stacked by severity",
      (el) => C.hbars(el, byFindings.map((r) => ({ label: r.name, values: r.totals, sid: r.scan_id })), { stack: stackKeys, labelWidth: 140, ariaLabel: "Findings by repository", emptyText: "No findings", onClick: (it) => { state.bf.repo = it.sid; state.btab = "anomalies"; renderBatch(); } }),
      { columns: ["Repository", "Critical", "High", "Medium", "Low"], rows: byFindings.map((r) => [r.name, r.totals.critical, r.totals.high, r.totals.medium, r.totals.low]) });
    const catCard = chartCard("Findings by category", "All repositories, stacked by severity",
      (el) => C.hbars(el, R.categories.map((c) => ({ label: c.category, values: c })), { stack: stackKeys, labelWidth: 150, ariaLabel: "Findings by category", emptyText: "No findings", onClick: (it) => { state.bf.cat = it.label; state.btab = "anomalies"; renderBatch(); } }),
      { columns: ["Category", "Critical", "High", "Medium", "Low"], rows: R.categories.map((c) => [c.category, c.critical, c.high, c.medium, c.low]) });

    const widespread = R.checks.filter((c) => c.fail + c.warn > 0).sort((a, b) => (b.fail + b.warn) - (a.fail + a.warn) || b.fail - a.fail).slice(0, 10);
    const spreadCard = chartCard("Most widespread problems", "Checks failing or warning in the most repositories",
      (el) => C.hbars(el, widespread.map((c) => ({ label: `${c.id} ${c.title}`, value: c.fail + c.warn, id: c.id })), { labelWidth: 260, seriesLabel: "repositories", color: C.cssVar("--s2"), emptyText: "Every check passes everywhere", ariaLabel: "Checks failing in the most repositories",
        onClick: (it) => { state.bf.mq = it.id; state.bf.mv = "all"; state.btab = "matrix"; renderBatch(); } }),
      { columns: ["Check", "Repositories failing", "Repositories warning", "Findings"], rows: widespread.map((c) => [`${c.id} ${c.title}`, c.fail, c.warn, c.total_findings]) },
      "section-gap");

    put(root,
      h("div", { class: "grid grid-main" }, anomalies, h("div", { class: "grid", style: { alignContent: "start" } }, postureCard, resultsCard)),
      spreadCard,
      h("div", { class: "grid grid-2 section-gap" }, findingsCard, catCard),
    );
  }

  // ------------------------------------------------------------------ repositories
  function batchRepos(root, R) {
    const order = { done: 0, running: 1, queued: 2, failed: 3 };
    const rows = R.repos.slice().sort((a, b) => (order[a.status] - order[b.status]) || ((a.score ?? 101) - (b.score ?? 101)));
    put(root, h("div", { class: "card" }, h("div", { class: "table-wrap" }, h("table", { class: "data" },
      h("thead", {}, h("tr", {}, h("th", {}, "Repository"), h("th", {}, "Score"), h("th", {}, "Findings"), h("th", { class: "num" }, "Failed checks"), h("th", { class: "num" }, "Threat findings"),
        h("th", {}, "Branches · PRs"), h("th", {}, "Review"), h("th", {}, "Scanned"), h("th", {}, ""))),
      h("tbody", {}, rows.map((r) => {
        if (r.status !== "done") {
          return h("tr", {}, h("td", {}, h("div", { class: "cell-title" }, r.name), h("div", { class: "cell-sub" }, r.project || "")),
            h("td", { colspan: "7", class: "muted" }, r.status === "failed" ? (r.error || "Failed").slice(0, 200) : r.message || "Waiting"), h("td", {}, runStatus(r)));
        }
        const v = vOf(r.scan_id);
        const reviewed = R.checks.filter((c) => c.cells[r.scan_id] && v[c.id] && v[c.id].verdict).length;
        const items = R.checks.filter((c) => c.cells[r.scan_id]).length;
        const st = r.stats || {};
        return h("tr", { class: "clickable", onclick: () => { location.hash = "#/scan/" + r.scan_id; } },
          h("td", {}, h("div", { class: "cell-title" }, r.name), h("div", { class: "cell-sub" }, [r.project, r.default_branch].filter(Boolean).join(" · "))),
          h("td", { class: "nowrap" }, h("span", { class: "grade " + r.grade }, r.grade), " ", h("span", { class: "num muted" }, String(r.score))),
          h("td", {}, h("div", { class: "inline" }, minibar(r.totals), h("span", { class: "num muted" }, n(sum4(r.totals))))),
          h("td", { class: "num" }, r.failing.length ? h("span", { title: r.failing.join(", ") }, n(r.failing.length)) : h("span", { class: "faint" }, "0")),
          h("td", { class: "num" }, r.threat_findings ? h("span", { class: "tag warn" }, icon("target"), n(r.threat_findings)) : h("span", { class: "faint" }, "0")),
          h("td", { class: "muted nowrap" }, `${n(st.branches_active)} active · ${n(st.branches_deleted)} deleted · ${n(st.prs_total)} PRs`),
          h("td", {}, h("div", { class: "review-mini", title: `${reviewed} of ${items} checks reviewed` }, h("div", { class: "bar slim" }, h("span", { style: { width: (items ? (reviewed / items) * 100 : 0) + "%" } })), h("span", { class: "num faint" }, `${reviewed}/${items}`))),
          h("td", { class: "muted" }, when(r.scanned_at)),
          h("td", { class: "num" }, h("a", { class: "btn sm", href: "#/scan/" + r.scan_id, onclick: (e) => e.stopPropagation() }, "Open", icon("arrowRight"))),
        );
      }))))));
  }

  // ------------------------------------------------------------------ check × repository matrix
  function paintMark(cell, sid, itemId) {
    const v = vOf(sid)[itemId] || {};
    const old = cell.querySelector(".mark-v");
    if (old) old.remove();
    if (v.verdict || v.note) cell.append(h("span", { class: "mark-v " + (v.verdict || "note"), title: v.verdict ? `Reviewer: ${v.verdict}` + (v.note ? ` — ${v.note}` : "") : `Note: ${v.note}` }, icon(v.verdict === "right" ? "check" : v.verdict === "wrong" ? "x" : "note")));
  }

  function matrixTable(checks, repos) {
    const SHORT = { fail: "Fail", warn: "Warn", pass: "Pass", na: "N/A" };
    const head = h("tr", {}, h("th", { class: "mx-check" }, "Check"), repos.map((r) => h("th", { class: "mx-repo", title: `${r.project ? r.project + " / " : ""}${r.name} · score ${r.score}` },
      h("a", { href: "#/scan/" + r.scan_id }, h("span", { class: "mx-repo-name" }, r.name)), h("span", { class: "grade sm " + r.grade }, r.grade))));
    const rows = [];
    let cat = null;
    checks.forEach((c) => {
      if (c.category !== cat) {
        cat = c.category;
        rows.push(h("tr", { class: "mx-group" }, h("th", { colspan: String(repos.length + 1), scope: "colgroup" }, cat)));
      }
      rows.push(h("tr", {},
        h("th", { class: "mx-check", scope: "row" }, h("span", { class: "kbd-id" }, c.id), h("span", { class: "mx-title" }, c.title)),
        repos.map((r) => {
          const x = c.cells[r.scan_id];
          if (!x) return h("td", { class: "mx-cell" }, h("span", { class: "faint" }, "—"));
          const btn = h("button", {
            type: "button", class: "mcell " + x.status, "aria-label": `${c.id} in ${r.name}: ${STATUS[x.status].label}${x.findings ? `, ${x.findings} findings` : ""}`,
            title: `${r.name}: ${x.summary || ""}`, onclick: () => showCheckCell(c.id, r.scan_id),
          }, icon(STATUS[x.status].icon), h("span", { class: "mcell-label" }, x.findings ? n(x.findings) : SHORT[x.status]));
          btn.dataset.scan = r.scan_id;
          btn.dataset.item = c.id;
          paintMark(btn, r.scan_id, c.id);
          return h("td", { class: "mx-cell" }, btn);
        })));
    });
    return h("div", { class: "table-wrap matrix-wrap" }, h("table", { class: "matrix" }, h("thead", {}, head), h("tbody", {}, rows)));
  }

  function batchMatrix(root, R) {
    const f = state.bf;
    const repos = doneRepos();
    const holder = h("div", { class: "card" });
    const mixed = (c) => new Set(Object.values(c.cells).map((x) => x.status)).size > 1;
    const counts = {
      all: R.checks.length,
      failing: R.checks.filter((c) => c.fail).length,
      attention: R.checks.filter((c) => c.fail + c.warn).length,
      mixed: R.checks.filter(mixed).length,
      threat: R.checks.filter((c) => c.threat).length,
      unreviewed: R.checks.filter((c) => Object.entries(c.cells).some(([sid, x]) => (x.status === "fail" || x.status === "warn") && !((vOf(sid)[c.id] || {}).verdict))).length,
    };
    const draw = () => {
      const q = (f.mq || "").toLowerCase();
      const v = f.mv || "attention";
      const pick = R.checks.filter((c) => {
        if (v === "failing" && !c.fail) return false;
        if (v === "attention" && !(c.fail + c.warn)) return false;
        if (v === "mixed" && !mixed(c)) return false;
        if (v === "threat" && !c.threat) return false;
        if (v === "unreviewed" && !Object.entries(c.cells).some(([sid, x]) => (x.status === "fail" || x.status === "warn") && !((vOf(sid)[c.id] || {}).verdict))) return false;
        return !q || (c.id + " " + c.title + " " + c.category).toLowerCase().includes(q);
      });
      put(holder, pick.length && repos.length ? matrixTable(pick, repos) : h("div", { class: "empty" }, icon("shieldCheck"), repos.length ? "No checks match the filters." : "No finished repositories yet."));
    };
    put(root,
      h("div", { class: "toolbar" },
        seg([["attention", "Needs attention", counts.attention], ["failing", "Failing", counts.failing], ["mixed", "Inconsistent", counts.mixed], ["unreviewed", "Unreviewed", counts.unreviewed], ["threat", "Threat pack", counts.threat], ["all", "All", counts.all]],
          f.mv || "attention", (val) => { f.mv = val; renderBatch(); }),
        searchBox(f.mq, "Search checks", (val) => { f.mq = val; draw(); }),
        h("span", { class: "spacer" }),
        h("div", { class: "mx-legend" }, ["fail", "warn", "pass", "na"].map((k) => h("span", { class: "mcell static " + k }, icon(STATUS[k].icon), STATUS[k].label)),
          h("span", { class: "faint" }, "· numbers = findings · click a cell to review")),
      ),
      holder,
    );
    draw();
  }

  function showCheckCell(checkId, sid) {
    const c = state.bchecks[checkId];
    const r = state.brepos[sid];
    if (!c || !r) return;
    const x = c.cells[sid];
    const fs = state.breport.findings.filter((f) => f.scan_id === sid && f.check_id === checkId);
    const note = h("textarea", { class: "note", placeholder: `Reviewer note for ${checkId} in ${r.name}`, "aria-label": "Reviewer note" });
    note.value = (vOf(sid)[checkId] || {}).note || "";
    note.addEventListener("change", () => setVerdict(sid, checkId, undefined, note.value.trim() || null).then(() => toast("Note saved")));
    const others = doneRepos().filter((o) => o.scan_id !== sid && c.cells[o.scan_id]);
    openDrawer(
      h("div", { class: "drawer-head" },
        h("div", { style: { flex: 1 } },
          h("div", { style: { display: "flex", gap: "8px", alignItems: "center", flexWrap: "wrap" } }, statusBadge(x.status), h("span", { class: "kbd-id" }, c.id), h("span", { class: "tag repo-tag" }, icon("git"), r.name), c.threat ? h("span", { class: "tag" }, icon("target"), "WFX Loot") : null),
          h("h3", {}, c.title)),
        h("button", { class: "btn ghost icon-only", "aria-label": "Close", onclick: () => closeDrawer() }, icon("x"))),
      h("div", { class: "drawer-body" },
        h("div", {}, x.summary || ""),
        h("dl", { class: "kv" },
          h("dt", {}, "Repository"), h("dd", {}, h("a", { href: "#/scan/" + sid }, (r.project ? r.project + " / " : "") + r.name)),
          h("dt", {}, "Category"), h("dd", {}, c.category),
          h("dt", {}, "Severity"), h("dd", {}, x.findings ? sevBadge(x.severity) : "—"),
          h("dt", {}, "Findings"), h("dd", {}, n(x.findings))),
        h("div", { class: "callout" }, h("h4", {}, "What is checked"), c.description || "—"),
        h("div", { class: "callout rec" }, h("h4", {}, "Recommendation"), c.recommendation || "—"),
        fs.length ? h("ul", { class: "mini-findings" }, fs.slice(0, 12).map((f) => h("li", { tabindex: "0", onclick: () => openBatchFinding(f), onkeydown: (e) => { if (e.key === "Enter") openBatchFinding(f); } },
          sevBadge(f.severity), h("span", { class: "grow" }, f.title), icon("chevRight"))),
          fs.length > 12 ? h("li", { onclick: () => { state.bf.repo = sid; state.bf.check = checkId; state.btab = "anomalies"; closeDrawer(false); renderBatch(); } }, h("span", { class: "grow muted" }, `View all ${n(fs.length)} findings`), icon("arrowRight")) : null) : null,
        others.length ? h("div", {}, h("div", { class: "faint", style: { fontSize: "12px", marginBottom: "6px" } }, "Same check in the other repositories"),
          h("div", { class: "tags", style: { marginTop: 0 } }, others.map((o) => {
            const ox = c.cells[o.scan_id];
            return h("button", { type: "button", class: "mcell small " + ox.status, onclick: () => showCheckCell(checkId, o.scan_id), title: ox.summary || "" }, icon(STATUS[ox.status].icon), o.name);
          }))) : null,
        h("div", {}, h("div", { class: "faint", style: { fontSize: "12px", marginBottom: "6px" } }, `Reviewer verdict for ${r.name}`), verdictControl(checkId, false, sid)),
        note,
      ),
    );
  }

  // ------------------------------------------------------------------ anomalies (all findings, every repository)
  function batchAnomalies(root, R) {
    const f = state.bf;
    const all = R.findings;
    const sc = counts(all, "severity");
    const cats = [...new Set(all.map((x) => x.category))].sort();
    const repos = doneRepos();
    const body = h("div", { class: "card" });
    const draw = () => {
      const q = (f.q || "").toLowerCase();
      const pick = all.filter((x) => (!f.sev || f.sev === "all" || x.severity === f.sev) && (!f.cat || x.category === f.cat) && (!f.repo || x.scan_id === f.repo)
        && (!f.check || x.check_id === f.check)
        && (!q || (x.title + " " + x.description + " " + x.location + " " + (x.actor || "") + " " + x.check_id + " " + x.repo).toLowerCase().includes(q)));
      const shown = pick.slice(0, 500);
      put(body, pick.length ? h("div", { class: "table-wrap" }, h("table", { class: "data" },
        h("thead", {}, h("tr", {}, h("th", {}, "Severity"), h("th", {}, "Repository"), h("th", {}, "Finding"), h("th", {}, "Check"), h("th", {}, "Actor"), h("th", {}, "When"), h("th", {}, "Verdict"))),
        h("tbody", {}, shown.map((x) => h("tr", { class: "clickable", onclick: () => openBatchFinding(x) },
          h("td", {}, sevBadge(x.severity)),
          h("td", { class: "nowrap" }, h("div", { class: "cell-title" }, x.repo), h("div", { class: "cell-sub" }, x.project || "")),
          h("td", {}, h("div", { class: "cell-title" }, x.title), h("div", { class: "cell-sub" }, x.description.slice(0, 160)), x.location ? h("div", { class: "cell-sub mono" }, x.location.slice(0, 90)) : null),
          h("td", { class: "kbd-id nowrap" }, x.check_id),
          h("td", { class: "nowrap" }, x.actor || "—"),
          h("td", { class: "muted" }, when(x.when)),
          h("td", {}, verdictControl(x.id, true, x.scan_id)),
        ))),
      )) : h("div", { class: "empty" }, icon("shieldCheck"), "No anomalies match the filters."),
      pick.length > shown.length ? h("div", { class: "empty" }, `Showing ${shown.length} of ${n(pick.length)} — refine the filters or download the JSON report.`) : null);
    };
    const repoSel = h("select", { class: "select", "aria-label": "Repository", onchange: (e) => { f.repo = e.target.value || null; draw(); } },
      h("option", { value: "" }, "All repositories"), repos.map((r) => h("option", { value: r.scan_id, selected: f.repo === r.scan_id }, r.name)));
    const catSel = h("select", { class: "select", "aria-label": "Category", onchange: (e) => { f.cat = e.target.value || null; draw(); } },
      h("option", { value: "" }, "All categories"), cats.map((c) => h("option", { value: c, selected: f.cat === c }, c)));
    put(root,
      R.findings_truncated ? h("div", { class: "banner" }, icon("info"), h("div", {}, "Only the first 6,000 findings are shown here. Open a repository's own report or download the JSON for everything.")) : null,
      h("div", { class: "toolbar" },
        seg([["all", "All", all.length], ...SEVS.map((s) => [s, SEV_LABEL[s], sc[s] || 0])], f.sev || "all", (v) => { f.sev = v; renderBatch(); }),
        repoSel, catSel,
        f.check ? h("button", { class: "btn sm", onclick: () => { f.check = null; renderBatch(); } }, "Check: " + f.check, icon("x")) : null,
        searchBox(f.q, "Search findings, files, people", (v) => { f.q = v; draw(); }),
      ),
      body,
    );
    draw();
  }

  // ------------------------------------------------------------------ threats
  function batchThreats(root, R) {
    const repos = doneRepos();
    if (!R.threat_packs.length) { put(root, h("div", { class: "card empty" }, icon("target"), "No threat pack is enabled (DDF_THREAT_PACKS).")); return; }
    const stackKeys = ["critical", "high", "medium", "low"].map((k) => ({ key: k, label: SEV_LABEL[k], color: sevColor(k) }));
    put(root, R.threat_packs.map((pack, i) => {
      const checks = R.checks.filter((c) => c.threat === pack.id);
      const failingAnywhere = checks.filter((c) => c.fail).length;
      const exposed = pack.repos.filter((r) => r.findings);
      const top = pack.top.map((k) => state.bkeys[k]).filter(Boolean).slice(0, 12);
      return h("div", { class: i ? "section-gap" : "" },
        h("div", { class: "card pack-hero" },
          h("div", {},
            h("div", { class: "eyebrow" }, "Threat pack"),
            h("h2", {}, pack.name, h("span", { class: "muted", style: { fontWeight: 450, fontSize: "15px", marginLeft: "10px" } }, pack.tagline)),
            h("p", {}, pack.description),
            pack.techniques.length ? h("div", { class: "tags" }, pack.techniques.map((t) => h("span", { class: "tag mitre", title: `${t.count} finding${t.count === 1 ? "" : "s"}` }, t.id, h("span", { class: "faint" }, " ×" + t.count)))) : null,
            h("div", { class: "faint", style: { marginTop: "10px", fontSize: "12px" } }, (pack.references || []).join(" · ")),
          ),
          h("div", { class: "pack-stats" },
            h("div", { class: "stat" }, h("span", { class: "stat-label" }, "Findings"), h("span", { class: "stat-value" }, n(pack.findings))),
            h("div", { class: "stat" }, h("span", { class: "stat-label" }, "Repositories exposed"), h("span", { class: "stat-value" }, `${exposed.length}/${repos.length}`)),
            h("div", { class: "stat" }, h("span", { class: "stat-label" }, "Checks failing"), h("span", { class: "stat-value" }, `${failingAnywhere}/${checks.length}`)),
          ),
        ),
        h("div", { class: "grid grid-2 section-gap", style: { alignItems: "start" } },
          chartCard("Exposure by repository", `${pack.name} findings, stacked by severity`,
            (el) => C.hbars(el, pack.repos.map((r) => ({ label: r.repo, values: r.by_severity, sid: r.scan_id })), { stack: stackKeys, labelWidth: 140, ariaLabel: `${pack.name} findings by repository`, emptyText: "No findings",
              onClick: (it) => { state.bf.repo = it.sid; state.bf.cat = null; state.bf.q = ""; state.btab = "anomalies"; renderBatch(); } }),
            { columns: ["Repository", "Critical", "High", "Medium", "Low"], rows: pack.repos.map((r) => [r.repo, r.by_severity.critical, r.by_severity.high, r.by_severity.medium, r.by_severity.low]) }),
          h("div", { class: "card" }, h("div", { class: "card-head" }, h("div", {}, h("h3", { class: "card-title" }, "Highest-severity indicators"), h("p", { class: "card-sub" }, "Across every repository"))),
            h("div", { class: "card-body" }, top.length ? h("ul", { class: "mini-findings flush" }, top.map((f) => h("li", { tabindex: "0", onclick: () => openBatchFinding(f), onkeydown: (e) => { if (e.key === "Enter") openBatchFinding(f); } },
              sevBadge(f.severity), h("span", { class: "grow" }, f.title), h("span", { class: "tag repo-tag" }, f.repo), icon("chevRight")))) : h("div", { class: "empty" }, icon("shieldCheck"), "No indicators found."))),
        ),
        h("div", { class: "group-head" }, `${pack.name} checks by repository`, h("span", { class: "line" }), `${checks.length} checks`),
        h("div", { class: "card" }, repos.length ? matrixTable(checks, repos) : h("div", { class: "empty" }, "No finished repositories yet.")),
      );
    }));
  }

  // ------------------------------------------------------------------ collective notes
  function collectNotes() {
    const R = state.breport;
    const out = [];
    doneRepos().forEach((r) => {
      Object.entries(vOf(r.scan_id)).forEach(([itemId, v]) => {
        if (!v || (!v.verdict && !v.note)) return;
        const c = state.bchecks[itemId];
        const f = c ? null : state.bkeys[r.scan_id + ":" + itemId];
        if (c && c.cells[r.scan_id]) {
          const x = c.cells[r.scan_id];
          out.push({ sid: r.scan_id, repo: r.name, project: r.project, item: itemId, kind: "check", check: c.id, title: c.title, severity: x.severity, status: x.status, findings: x.findings, ...v });
        } else if (f) {
          out.push({ sid: r.scan_id, repo: r.name, project: r.project, item: itemId, kind: "finding", check: f.check_id, title: f.title, severity: f.severity, finding: f, ...v });
        }
      });
    });
    return out.sort((a, b) => String(b.updated_at || "").localeCompare(String(a.updated_at || "")));
  }

  function batchNotes(root, R) {
    const f = state.bf;
    const notes = collectNotes();
    const repos = doneRepos();
    const unreviewed = [];
    R.checks.forEach((c) => Object.entries(c.cells).forEach(([sid, x]) => {
      if ((x.status === "fail" || x.status === "warn") && !((vOf(sid)[c.id] || {}).verdict) && state.brepos[sid]) {
        unreviewed.push({ sid, repo: state.brepos[sid].name, project: state.brepos[sid].project, item: c.id, kind: "check", check: c.id, title: c.title, severity: x.severity, status: x.status, findings: x.findings, pending: true });
      }
    }));
    unreviewed.sort((a, b) => (a.status === b.status ? 0 : a.status === "fail" ? -1 : 1) || SEVS.indexOf(a.severity) - SEVS.indexOf(b.severity));
    const c = {
      all: notes.length, right: notes.filter((x) => x.verdict === "right").length, wrong: notes.filter((x) => x.verdict === "wrong").length,
      noted: notes.filter((x) => x.note).length, pending: unreviewed.length,
    };
    const list = h("div", {});
    const draw = () => {
      const v = f.nv || "all";
      const q = (f.nq || "").toLowerCase();
      const src = v === "pending" ? unreviewed : notes;
      const pick = src.filter((x) => (v === "all" || v === "pending" || (v === "noted" ? x.note : x.verdict === v)) && (!f.nrepo || x.sid === f.nrepo)
        && (!q || (x.title + " " + x.check + " " + x.repo + " " + (x.note || "")).toLowerCase().includes(q)));
      put(list, pick.length ? h("div", { class: "card notes" }, pick.slice(0, 400).map(noteRow))
        : h("div", { class: "card empty" }, icon("note"), v === "pending" ? "Every failing or warning check has a verdict." : notes.length ? "No notes match the filters." : "No verdicts or notes yet. Mark checks and findings Right ✓ or Wrong ✗ and add notes; they are collected here for every repository."));
    };
    const repoSel = h("select", { class: "select", "aria-label": "Repository", onchange: (e) => { f.nrepo = e.target.value || null; draw(); } },
      h("option", { value: "" }, "All repositories"), repos.map((r) => h("option", { value: r.scan_id, selected: f.nrepo === r.scan_id }, r.name)));

    const coverage = h("div", { class: "card" }, h("div", { class: "card-head" }, h("div", {}, h("h3", { class: "card-title" }, "Review coverage"), h("p", { class: "card-sub" }, "Checks with a reviewer verdict, per repository"))),
      h("div", { class: "card-body" }, h("div", { class: "coverage" }, repos.map((r) => {
        const v = vOf(r.scan_id);
        const items = R.checks.filter((x) => x.cells[r.scan_id]).length;
        const reviewed = R.checks.filter((x) => x.cells[r.scan_id] && v[x.id] && v[x.id].verdict).length;
        const right = Object.values(v).filter((x) => x.verdict === "right").length;
        const wrong = Object.values(v).filter((x) => x.verdict === "wrong").length;
        return h("div", { class: "cov-row" }, h("a", { href: "#/scan/" + r.scan_id, class: "cov-name" }, r.name),
          h("div", { class: "bar slim" }, h("span", { style: { width: (items ? (reviewed / items) * 100 : 0) + "%" } })),
          h("span", { class: "num faint nowrap" }, `${reviewed}/${items}`),
          h("span", { class: "nowrap cov-v" }, h("span", { class: "vchip right" }, icon("check"), n(right)), h("span", { class: "vchip wrong" }, icon("x"), n(wrong))));
      }))));

    put(root,
      coverage,
      h("div", { class: "toolbar section-gap" },
        seg([["all", "All verdicts & notes", c.all], ["right", "Right", c.right], ["wrong", "Wrong", c.wrong], ["noted", "With notes", c.noted], ["pending", "Awaiting review", c.pending]], f.nv || "all", (v) => { f.nv = v; renderBatch(); }),
        repoSel,
        searchBox(f.nq, "Search notes", (v) => { f.nq = v; draw(); }),
      ),
      list,
    );
    draw();
  }

  function noteRow(x) {
    const open = () => {
      if (x.kind === "check") showCheckCell(x.check, x.sid);
      else if (x.finding) openBatchFinding(x.finding);
    };
    const verdict = x.pending ? h("span", { class: "vbadge pending" }, icon("clock"), "Awaiting review")
      : x.verdict === "right" ? h("span", { class: "vbadge right" }, icon("check"), "Right")
      : x.verdict === "wrong" ? h("span", { class: "vbadge wrong" }, icon("x"), "Wrong")
      : h("span", { class: "vbadge" }, icon("note"), "Note");
    return h("div", { class: "note-row", tabindex: "0", role: "button", onclick: open, onkeydown: (e) => { if (e.key === "Enter") open(); } },
      verdict,
      h("div", { class: "note-main" },
        h("div", { class: "note-title" }, h("span", { class: "kbd-id" }, x.kind === "check" ? x.check : `${x.check} · finding`), x.title),
        x.note ? h("blockquote", { class: "note-text" }, x.note) : null,
        h("div", { class: "a-meta" }, repoChip(x.repo, x.sid), x.status ? statusBadge(x.status) : null, x.severity && (x.kind === "finding" || x.findings) ? sevBadge(x.severity) : null,
          x.findings ? h("span", { class: "faint" }, `${n(x.findings)} finding${x.findings === 1 ? "" : "s"}`) : null,
          x.updated_at ? h("span", { class: "faint" }, icon("clock"), when(x.updated_at)) : null)),
      x.pending ? verdictControl(x.item, true, x.sid) : icon("chevRight"));
  }

  // ================================================================== drawer
  function closeDrawer(refresh) {
    const d = document.getElementById("drawer");
    const wasOpen = d.classList.contains("open");
    d.classList.remove("open");
    d.setAttribute("aria-hidden", "true");
    document.getElementById("scrim").hidden = true;
    C.tip.hide();
    if (refresh === false) { state.bdirty = false; return; }
    if (wasOpen && state.bdirty && state.breport && state.batchId) { state.bdirty = false; renderBatch(); }
  }
  document.getElementById("scrim").addEventListener("click", () => closeDrawer());
  document.addEventListener("keydown", (e) => { if (e.key === "Escape" && !document.querySelector(".dd.open")) closeDrawer(); });

  function openDrawer(...kids) {
    const d = document.getElementById("drawer");
    put(d, ...kids);
    d.classList.add("open");
    d.setAttribute("aria-hidden", "false");
    document.getElementById("scrim").hidden = false;
    d.scrollTop = 0;
    d.querySelector("button").focus();
  }

  function evidenceValue(v) {
    if (Array.isArray(v)) return h("ul", { class: "evidence-list" }, v.slice(0, 80).map((x) => h("li", {}, typeof x === "object" ? JSON.stringify(x) : String(x))));
    if (v && typeof v === "object") return JSON.stringify(v);
    if (typeof v === "boolean") return v ? "yes" : "no";
    return String(v);
  }

  function openFinding(id) {
    const f = state.byId[id];
    if (!f) return;
    showFinding(f, { scanId: state.scanId, check: state.report.checklist.find((c) => c.id === f.check_id) });
  }

  // ctx: {scanId, check, repo, onCheck}
  function showFinding(f, ctx) {
    const check = ctx.check;
    const sid = ctx.scanId;
    const ev = Object.entries(f.evidence || {}).filter(([, v]) => v !== null && v !== undefined && v !== "");
    const codeKeys = new Set(["snippet", "commit", "last_commit", "fingerprint", "secret_preview", "file"]);
    const note = h("textarea", { class: "note", placeholder: "Reviewer note for this finding", "aria-label": "Reviewer note" });
    note.value = (vOf(sid)[f.id] || {}).note || "";
    note.addEventListener("change", () => setVerdict(sid, f.id, undefined, note.value.trim() || null).then(() => toast("Note saved")));
    openDrawer(
      h("div", { class: "drawer-head" },
        h("div", { style: { flex: 1 } }, h("div", { style: { display: "flex", gap: "8px", alignItems: "center", flexWrap: "wrap" } }, sevBadge(f.severity), h("span", { class: "kbd-id" }, f.check_id), f.threat ? h("span", { class: "tag" }, icon("target"), "WFX Loot") : null,
          ctx.repo ? h("span", { class: "tag repo-tag" }, icon("git"), ctx.repo) : null),
          h("h3", {}, f.title)),
        h("button", { class: "btn ghost icon-only", "aria-label": "Close", onclick: closeDrawer }, icon("x")),
      ),
      h("div", { class: "drawer-body" },
        h("div", {}, f.description),
        h("dl", { class: "kv" },
          h("dt", {}, "Location"), h("dd", { class: "mono" }, f.location || "—"),
          h("dt", {}, "Actor"), h("dd", {}, f.actor || "—"),
          h("dt", {}, "When"), h("dd", {}, f.when ? fmtDate(f.when) : "—"),
          ctx.repo ? [h("dt", {}, "Repository"), h("dd", {}, ctx.repo)] : null,
          h("dt", {}, "Check"), h("dd", {}, check ? (ctx.onCheck ? h("a", { href: "#", onclick: (e) => { e.preventDefault(); ctx.onCheck(); } }, `${check.id} · ${check.title}`) : `${check.id} · ${check.title}`) : f.check_id),
          h("dt", {}, "Category"), h("dd", {}, f.category),
        ),
        ev.length ? h("div", {}, h("div", { class: "callout" }, h("h4", {}, "Evidence"),
          h("dl", { class: "kv" }, ev.map(([k, v]) => [h("dt", {}, k.replace(/_/g, " ")), h("dd", { class: codeKeys.has(k) ? "code" : "" }, evidenceValue(v))])))) : null,
        h("div", { class: "callout rec" }, h("h4", {}, "Recommendation"), f.recommendation || (check && check.recommendation) || "—"),
        f.mitre && f.mitre.length ? h("div", {}, h("div", { class: "faint", style: { fontSize: "12px", marginBottom: "6px" } }, "MITRE ATT&CK"), h("div", { class: "tags", style: { marginTop: 0 } }, f.mitre.map((m) => h("span", { class: "tag mitre" }, m)))) : null,
        h("div", {}, h("div", { class: "faint", style: { fontSize: "12px", marginBottom: "6px" } }, "Reviewer verdict"), verdictControl(f.id, false, sid)),
        note,
      ),
    );
  }

  // ================================================================== boot
  async function boot() {
    try { await finishAzureSignIn(); } catch (error) { toast(error.message); }
    try { state.meta = await api("/api/meta"); } catch (_) { state.meta = null; }
    window.addEventListener("hashchange", route);
    route();
  }
  boot();
})();
