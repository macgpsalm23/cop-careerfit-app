/**
 * COP CareerFIT App — live job feed
 * ---------------------------------------------------------------------------
 * One Cloudflare Worker serving all three tracks. It queries several job
 * sources and returns a single merged, de-duplicated, newest-first list,
 * filtered to the track the page asks for (?track=cyber|cloud|ai).
 *
 * This replaces the three separate per-track Workers: one deployment, one set
 * of secrets, one cache. The page sends its own track, so nothing else changed.
 *
 * Why a Worker and not browser code:
 *   - Job APIs don't send CORS headers, so a browser can't call them directly.
 *   - API keys must never sit in a page anyone can view-source.
 *   - Running server-side lets 100 participants share one cached upstream call.
 *
 * Deploy: see the "Live job listings" section of SETUP.md.
 * The whole app works without this. If it is absent, misconfigured or down,
 * the Job Finder shows the board searches exactly as it does today.
 *
 * Environment variables (all optional):
 *   JOOBLE_KEY        Free key from https://jooble.org/api/about (Philippine coverage)
 *   CAREERJET_AFFID   Free affiliate id from https://www.careerjet.com/partners/
 *   ALLOW_ORIGIN      Comma-separated origin allowlist, e.g.
 *                     "https://cop-careerfit.pages.dev,https://careers.example.com"
 *                     SET THIS. Left unset the feed answers any origin, which
 *                     lets anyone else's site use your API quota.
 * ---------------------------------------------------------------------------
 */

const CACHE_SECONDS = 600;        // 10 min — a room full of people shares one upstream call
const MAX_RESULTS = 30;
const UPSTREAM_TIMEOUT_MS = 5000; // never let one slow source hold up the rest
const MAX_UPSTREAM_ROWS = 300;    // bound what any single source can hand us

/* Keeps unrelated postings out of the keyless boards, which return everything.
   One per track, plus a union for a request that names no track. */
const HINTS = {
  cyber: /(cyber|security|infosec|\bsoc\b|siem|threat|incident response|vulnerab|pentest|penetration test|\bgrc\b|compliance|\biam\b|identity|risk analyst|malware|forensic|appsec|devsecops)/i,
  cloud: /(cloud|\baws\b|amazon web services|\bazure\b|\bgcp\b|google cloud|devops|\bsre\b|site reliability|platform engineer|infrastructure|kubernetes|\bk8s\b|docker|terraform|\bci\/cd\b|systems?\s*admin|sysadmin|network engineer|virtuali[sz]|vmware|finops|observability|linux admin)/i,
  ai: /(machine learning|artificial intelligence|\bai\s|\bai\/|\bai-|data scien|data analyst|data analytics|data engineer|business intelligence|\bml\b|\bmlops\b|\bnlp\b|natural language|computer vision|\bllm\b|large language|generative ai|\bgen ?ai\b|deep learning|annotat|data label|prompt engineer|ai trainer|analytics engineer|research scientist)/i,
};
const DEFAULT_QUERY = { cyber: "cybersecurity analyst", cloud: "cloud engineer", ai: "data analyst" };

export default {
  async fetch(request, env, ctx) {
    const origin = request.headers.get("Origin") || "";
    const allow = pickOrigin(origin, env.ALLOW_ORIGIN);

    if (request.method === "OPTIONS") return new Response(null, { status: 204, headers: cors(allow) });
    if (request.method !== "GET") return json({ error: "GET only" }, 405, allow);

    const url = new URL(request.url);
    if (url.pathname === "/health") {
      return json({
        ok: true,
        sources: sourceNames(env),
        tracks: Object.keys(HINTS),
        originLocked: !!env.ALLOW_ORIGIN,
        note: "COP CareerFIT App live job feed is running."
      }, 200, allow);
    }

    const track = HINTS[url.searchParams.get("track")] ? url.searchParams.get("track") : "";
    const hint = track ? HINTS[track] : new RegExp(Object.values(HINTS).map(r => r.source).join("|"), "i");
    const q = str(url.searchParams.get("q"), 120) || DEFAULT_QUERY[track] || "analyst";
    const remote = url.searchParams.get("remote") === "1";
    const loc = str(url.searchParams.get("loc"), 60) || (remote ? "" : "Philippines");
    const days = clamp(parseInt(url.searchParams.get("days") || "14", 10) || 14, 1, 60);

    /* Edge cache keyed on the query only — never on the caller's origin, so a
       cached body can't leak one site's CORS header to another. CORS headers
       are attached fresh on the way out, below. */
    const cache = caches.default;
    const cacheKey = new Request(
      `${url.origin}/cache?t=${encodeURIComponent(track)}&q=${encodeURIComponent(q)}` +
      `&loc=${encodeURIComponent(loc)}&days=${days}&r=${remote ? 1 : 0}`,
      { method: "GET" }
    );
    const hit = await cache.match(cacheKey);
    if (hit) {
      const body = await hit.text();
      const r = json(JSON.parse(body), 200, allow);
      r.headers.set("X-Cache", "HIT");
      return r;
    }

    const ip = str(request.headers.get("CF-Connecting-IP"), 45) || "127.0.0.1";
    const ua = str(request.headers.get("User-Agent"), 180) || "Mozilla/5.0";

    const providers = [];
    if (env.JOOBLE_KEY) providers.push(["Jooble", () => jooble(env.JOOBLE_KEY, q, loc, remote)]);
    if (env.CAREERJET_AFFID) providers.push(["Careerjet", () => careerjet(env.CAREERJET_AFFID, q, loc, ip, ua)]);
    providers.push(["Remotive", () => remotive(q)]);
    providers.push(["RemoteOK", () => remoteok()]);
    providers.push(["Arbeitnow", () => arbeitnow()]);

    const jobs = [], ok = [], failed = [];
    const results = await Promise.allSettled(providers.map(([, fn]) => fn()));
    results.forEach((r, i) => {
      const name = providers[i][0];
      if (r.status === "fulfilled" && Array.isArray(r.value)) {
        ok.push(name);
        r.value.slice(0, MAX_UPSTREAM_ROWS).forEach(j => jobs.push(j));
      } else failed.push(name);
    });

    const cleaned = rank(jobs, q, days, remote, hint).slice(0, MAX_RESULTS);
    const payload = {
      ok: true, query: { track: track || "all", q, loc, days, remote }, count: cleaned.length,
      sources: ok, unavailable: failed, configured: sourceNames(env), jobs: cleaned
    };

    /* Store the body with no CORS header; add the caller's on every response. */
    ctx.waitUntil(cache.put(cacheKey, new Response(JSON.stringify(payload), {
      headers: { "Content-Type": "application/json;charset=utf-8", "Cache-Control": `public, max-age=${CACHE_SECONDS}` }
    })));
    return json(payload, 200, allow);
  }
};

/* ----------------------------- providers ------------------------------- */

/** Jooble — global aggregator with a Philippine index. */
async function jooble(key, q, loc, remote) {
  const host = /philippin/i.test(loc) ? "ph.jooble.org" : "jooble.org";
  const r = await timed(fetch(`https://${host}/api/${encodeURIComponent(key)}`, {
    method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ keywords: q, location: remote ? "" : loc, page: "1" })
  }));
  if (!r.ok) throw new Error("jooble " + r.status);
  const d = await r.json();
  return (d.jobs || []).map(j => norm({
    title: j.title, company: j.company, location: j.location, url: j.link,
    posted: parseDate(j.updated), snippet: strip(j.snippet), salary: j.salary,
    source: j.source ? `Jooble · ${str(j.source, 30)}` : "Jooble"
  }));
}

/** Careerjet — has an en_PH locale. Requires the caller's IP and UA. */
async function careerjet(affid, q, loc, ip, ua) {
  const p = new URLSearchParams({
    keywords: q, location: loc, affid, user_ip: ip, user_agent: ua,
    locale_code: /philippin/i.test(loc) ? "en_PH" : "en_GB", pagesize: "25", sort: "date"
  });
  const r = await timed(fetch(`https://public.api.careerjet.net/search?${p}`));
  if (!r.ok) throw new Error("careerjet " + r.status);
  const d = await r.json();
  return (d.jobs || []).map(j => norm({
    title: j.title, company: j.company, location: j.locations, url: j.url,
    posted: parseDate(j.date), snippet: strip(j.description), salary: j.salary,
    source: j.site ? `Careerjet · ${str(j.site, 30)}` : "Careerjet"
  }));
}

/** Remotive — remote-only, no key. */
async function remotive(q) {
  const r = await timed(fetch(`https://remotive.com/api/remote-jobs?search=${encodeURIComponent(q)}&limit=25`));
  if (!r.ok) throw new Error("remotive " + r.status);
  const d = await r.json();
  return (d.jobs || []).map(j => norm({
    title: j.title, company: j.company_name, location: j.candidate_required_location || "Remote",
    url: j.url, posted: parseDate(j.publication_date), snippet: strip(j.description),
    salary: j.salary, source: "Remotive", remote: true
  }));
}

/** RemoteOK — remote-only, no key. First array element is a legal notice. */
async function remoteok() {
  const r = await timed(fetch("https://remoteok.com/api", { headers: { "User-Agent": "COPCareerFIT/1.0" } }));
  if (!r.ok) throw new Error("remoteok " + r.status);
  const d = await r.json();
  const rows = Array.isArray(d) ? d.filter(x => x && x.position) : [];
  return rows.map(j => norm({
    title: j.position, company: j.company, location: j.location || "Remote",
    url: j.url || (j.id ? `https://remoteok.com/remote-jobs/${encodeURIComponent(j.id)}` : ""),
    posted: parseDate(j.date), snippet: strip(j.description),
    salary: j.salary_min ? `${j.salary_min}–${j.salary_max}` : "", source: "RemoteOK", remote: true
  }));
}

/** Arbeitnow — no key, Europe-leaning but flags remote roles. */
async function arbeitnow() {
  const r = await timed(fetch("https://www.arbeitnow.com/api/job-board-api"));
  if (!r.ok) throw new Error("arbeitnow " + r.status);
  const d = await r.json();
  return (d.data || []).map(j => norm({
    title: j.title, company: j.company_name, location: j.location || (j.remote ? "Remote" : ""),
    url: j.url, posted: j.created_at ? new Date(j.created_at * 1000).toISOString() : null,
    snippet: strip(j.description), salary: "", source: "Arbeitnow", remote: !!j.remote
  }));
}

/* ------------------------------ helpers -------------------------------- */

function sourceNames(env) {
  const s = ["Remotive", "RemoteOK", "Arbeitnow"];
  if (env.JOOBLE_KEY) s.unshift("Jooble");
  if (env.CAREERJET_AFFID) s.unshift("Careerjet");
  return s;
}

/**
 * Resolve the Access-Control-Allow-Origin value.
 * With ALLOW_ORIGIN set, only an exact match in the list is echoed back; any
 * other caller gets a value that matches nothing, so the browser refuses the
 * response. With it unset we fall back to "*" and the /health endpoint reports
 * originLocked:false so you can see that you have not locked it down yet.
 */
function pickOrigin(origin, allowList) {
  if (!allowList) return "*";
  const allowed = String(allowList).split(",").map(s => s.trim()).filter(Boolean);
  return allowed.includes(origin) ? origin : (allowed[0] || "null");
}

/** Abort a slow upstream rather than making the whole request wait. */
function timed(promise) {
  return Promise.race([
    promise,
    new Promise((_, rej) => setTimeout(() => rej(new Error("upstream timeout")), UPSTREAM_TIMEOUT_MS))
  ]);
}

/**
 * Only ever pass on an http(s) link.
 * Job boards accept user-submitted postings, so a "url" from upstream is
 * untrusted input. The page validates again before it renders an href, but a
 * javascript: or data: URL has no business leaving this Worker either.
 */
function safeUrl(u) {
  const s = String(u == null ? "" : u).replace(/[\u0000-\u001f\u007f-\u009f]/g, "").trim();
  return /^https?:\/\//i.test(s) ? s.slice(0, 500) : "";
}

function norm(j) {
  return {
    title: str(j.title, 160), company: str(j.company, 120), location: str(j.location, 120),
    url: safeUrl(j.url), posted: j.posted || null, snippet: str(j.snippet, 260),
    salary: str(j.salary, 80), source: str(j.source, 60), remote: !!j.remote
  };
}

/**
 * Drop irrelevant, unusable and stale postings, de-duplicate, sort newest first.
 * The keyless boards return their whole feed, so relevance filtering here is
 * what stops a "Data Analyst" search returning sales roles.
 */
function rank(jobs, q, days, remote, hint) {
  const tokens = q.toLowerCase().split(/[^a-z0-9+#]+/).filter(t => t.length > 2);
  const cutoff = Date.now() - days * 864e5;
  const seen = new Set();
  const out = [];

  for (const j of jobs) {
    if (!j.title || !j.url) continue;            // url is "" if it failed safeUrl
    const hay = (j.title + " " + j.snippet).toLowerCase();
    if (tokens.length && !tokens.some(t => hay.includes(t))) continue;
    if (!hint.test(j.title) && !hint.test(j.snippet)) continue;
    if (j.posted) { const t = Date.parse(j.posted); if (!isNaN(t) && t < cutoff) continue; }
    if (remote && !j.remote && !/remote|work from home|anywhere/i.test(j.location + " " + j.title)) continue;

    const key = (j.title + "|" + j.company).toLowerCase().replace(/[^a-z0-9|]/g, "");
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(j);
  }
  out.sort((a, b) => (b.posted ? Date.parse(b.posted) : 0) - (a.posted ? Date.parse(a.posted) : 0));
  return out;
}

function parseDate(v) {
  if (!v) return null;
  if (typeof v === "number") return new Date(v * (v > 1e11 ? 1 : 1000)).toISOString();
  const t = Date.parse(String(v).slice(0, 60).replace(" ", "T"));
  return isNaN(t) ? null : new Date(t).toISOString();
}
function strip(html) {
  return String(html || "").slice(0, 4000)
    .replace(/<[^>]*>/g, " ").replace(/&[a-z]+;/gi, " ").replace(/\s+/g, " ").trim();
}
function str(v, max) {
  return String(v == null ? "" : v).replace(/[\u0000-\u001f\u007f]/g, " ").trim().slice(0, max);
}
function clamp(n, a, b) { return Math.max(a, Math.min(b, n)); }

function cors(allow) {
  return {
    "Access-Control-Allow-Origin": allow,
    "Access-Control-Allow-Methods": "GET,OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type",
    "Access-Control-Max-Age": "86400",
    "Vary": "Origin"
  };
}

function json(obj, status, allow) {
  return new Response(JSON.stringify(obj), {
    status: status || 200,
    headers: {
      "Content-Type": "application/json;charset=utf-8",
      "Cache-Control": `public, max-age=${CACHE_SECONDS}`,
      "X-Content-Type-Options": "nosniff",
      "Referrer-Policy": "no-referrer",
      ...cors(allow || "*")
    }
  });
}

/* Exported for the test suite. Cloudflare only ever calls the default export,
   so these extra names cost nothing at runtime. */
export { rank, norm, safeUrl, pickOrigin, str, strip, parseDate, clamp, HINTS };
