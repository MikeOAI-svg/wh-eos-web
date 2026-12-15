// Server-side AI endpoint for the Warriors Heart EOS app.
// The browser NEVER sees the Anthropic API key — it lives only in Netlify's environment (ANTHROPIC_API_KEY).
// Every request must carry a valid Firebase ID token from a signed-in user of THIS workspace, and may only
// invoke one of the allow-listed tasks below (prompts + token caps are fixed here), so the public URL can't
// be used as an open, bill-draining Claude proxy.
import { createRemoteJWKSet, jwtVerify } from "jose";

const PROJECT_ID = "wh-operating-system";                       // your Firebase project
const ISSUER = `https://securetoken.google.com/${PROJECT_ID}`;
const JWKS = createRemoteJWKSet(new URL("https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com"));
const MODEL = "claude-sonnet-5-5";                              // latest Sonnet — fast + sharp, the default for every task
const MODEL_PRO = "claude-opus-5-5";                            // top model, used for the heavy synthesis tasks (L10 recap, Scorecard insight)

function json(status, obj){ return { statusCode: status, headers: { "content-type": "application/json" }, body: JSON.stringify(obj) }; }

// ── Allow-listed tasks. The browser only picks a task name and sends structured data; the prompt and the
//    max-token cap for each task live here on the server.
const TASKS = {
  sharpen_rock(p){
    const idea = String(p.idea || "").slice(0, 2000);
    const owner = String(p.owner || "").slice(0, 120);
    const notes = String(p.context || "").slice(0, 2000);
    return {
      maxTokens: 2000,   // build 293: was 1024 — room so a long Rock + 5 milestones never gets cut off mid-JSON
      system: "You are an expert EOS (Entrepreneurial Operating System / Traction) implementer helping a leadership team write a strong quarterly Rock — a single, specific 90-day priority owned by one person. Favor a concrete, measurable outcome over a vague activity. Reply with ONLY a JSON object — no prose, no markdown, no code fences.",
      user: `Turn this rough Rock idea into a sharp, SMART Rock.\n\nRough idea: ${idea}\nOwner: ${owner || "(unassigned)"}\n${notes ? `Notes already written:\n${notes}\n` : ""}\nReturn JSON shaped EXACTLY like:\n{"title":"<punchy Rock title, 70 chars or fewer>","smart":{"s":"Specific — what exactly will be true","m":"Measurable — the number/target that proves it's done","a":"Achievable — realistic in 90 days","rel":"Relevant — why it matters to the company","t":"Time-bound — the key dates"},"milestones":[{"text":"<checkpoint>"}]}\nGive 3–5 milestones. Keep each SMART field to one or two sentences.`
    };
  },
  l10_minutes(p){
    const team = String(p.teamName || "the team").slice(0, 120);
    const transcript = String(p.transcript || "").slice(0, 12000);
    const rating = String(p.rating || "").slice(0, 40);
    return {
      model: MODEL_PRO,
      maxTokens: 1600,
      system: "You are a seasoned EOS/Traction implementer writing the official recap of a weekly Level 10 Meeting for a leadership team. Write like a sharp chief of staff: lead with what was DECIDED and which issues got SOLVED (IDS), then the to-dos with their owners. Use the real names, numbers, and dates from the notes — never invent any. Be specific and concrete; cut every filler word, hedge, and generic line. If the notes are thin, keep it short rather than padding. Reply with ONLY a JSON object — no prose, no markdown, no code fences.",
      user: `Write the recap for ${team}'s Level 10 Meeting from the raw notes below.\n\nNOTES:\n${transcript || "(no notes were recorded)"}\n\nAverage meeting rating: ${rating || "(n/a)"}\n\nReturn JSON shaped EXACTLY like:\n{"summary":"<a tight recap in 4–7 sentences: the decisions made, the issues solved, and the key to-dos WITH owners and any due dates. Lead with the most important outcome. No preamble like 'In this meeting'.>","cascade":"<the Cascading Message, ready to forward to departments as-is: 2–4 crisp sentences covering ONLY what everyone needs to hear — a decision, a change, a win, or an ask. Plain, direct, no fluff.>"}`
    };
  },
  ask_app(p){
    const question = String(p.question || "").slice(0, 1000);
    const digest = String(p.digest || "").slice(0, 16000);
    return {
      maxTokens: 1200,
      system: "You are a helpful assistant embedded in a company's EOS (Entrepreneurial Operating System / Traction) app. Answer the user's question using ONLY the DATA provided about this company's teams, Rocks, Scorecard, issues, to-dos, accountability chart, and vision. Use real names and numbers from the data. If the answer isn't in the data, say you don't see it in the app rather than guessing. You may add brief EOS best-practice guidance when it's clearly helpful. Keep it concise — short paragraphs or bullet lines. Plain text (you may use - bullets, 1. numbering, and **bold**), never JSON or code fences.",
      user: `DATA (this company's operating system):\n${digest || "(no data available)"}\n\n----------\nQUESTION: ${question}`
    };
  },
  suggest_lma(p){
    const role = String(p.role || "").slice(0, 160);
    const parentRole = String(p.parentRole || "").slice(0, 160);
    const existing = String(p.existing || "").slice(0, 1000);
    const company = String(p.company || "a company").slice(0, 300);
    return {
      maxTokens: 600,
      system: "You are an expert EOS (Entrepreneurial Operating System) implementer defining a seat's Roles — the handful of core accountabilities (the 'R' in LMA) that say what a seat owns. Each is a short, specific, outcome-oriented phrase (3–8 words), in the company's own language. Reply with ONLY a JSON object — no prose, no code fences.",
      user: `Suggest the key Roles / Responsibilities for this seat on the accountability chart.\n\nSeat / Role: ${role}\nReports to: ${parentRole || "(top of the chart)"}\nCompany: ${company}\n${existing ? `Already listed (do NOT repeat these): ${existing}\n` : ""}\nReturn JSON shaped EXACTLY like: {"roles":["<accountability 1>","<accountability 2>","<accountability 3>","<accountability 4>","<accountability 5>"]}\nGive 5 concise, distinct accountabilities that fit this seat.`
    };
  },
  rock_alignment(p){
    const vto = String(p.vto || "").slice(0, 8000);
    const quarter = String(p.quarter || "").slice(0, 40);
    const rocksArr = Array.isArray(p.rocks) ? p.rocks.slice(0, 200) : [];
    const rocksText = rocksArr.map((r, i) =>
      `${i + 1}. [${String(r.team || "").slice(0, 80)}] ${String(r.title || "(untitled)").slice(0, 200)} — ${String(r.owner || "no owner").slice(0, 80)} (${String(r.status || "on").slice(0, 12)})`
    ).join("\n").slice(0, 10000);
    return {
      model: MODEL_PRO,
      maxTokens: 1500,
      system: "You are a seasoned EOS/Traction implementer reviewing a company's quarterly Rocks against its V/TO (Vision/Traction Organizer). Judge two things: (1) OVERLAP — Rocks across different teams that duplicate, depend on, or significantly overlap one another, so effort is redundant or needs coordinating; (2) ALIGNMENT — whether each Rock clearly ladders up to the company's Core Focus, 1-Year goals, Company Rocks, or 3-Year picture. Use the Rocks' real titles and team names. Never invent Rocks or V/TO items. If something is genuinely fine, say little about it. Reply with ONLY a JSON object — no prose, no markdown, no code fences.",
      user: `COMPANY V/TO:\n${vto || "(no V/TO on file)"}\n\nALL QUARTERLY ROCKS${quarter ? ` (${quarter})` : ""} — numbered, with [team], owner, and status:\n${rocksText || "(no Rocks)"}\n\nReturn JSON shaped EXACTLY like:\n{"summary":"<1–2 sentence overall read of how well this quarter's Rocks line up with the V/TO>","overlaps":[{"rocks":["<team: title>","<team: title>"],"why":"<what overlaps and the risk — one sentence>"}],"misaligned":[{"rock":"<team: title>","why":"<why it doesn't clearly support the V/TO — one sentence>"}],"gaps":["<a V/TO goal or priority that has NO Rock driving it>"],"alignedNote":"<one sentence naming the Rocks that clearly ladder up well>"}\nInclude an entry only when it's real; use empty arrays when there's nothing to report. Keep every \"why\" to a single sentence.`
    };
  },
  scorecard_insight(p){
    const team = String(p.teamName || "the team").slice(0, 120);
    const quarter = String(p.quarter || "").slice(0, 40);
    const digest = String(p.digest || "").slice(0, 10000);
    return {
      model: MODEL_PRO,
      maxTokens: 1200,
      system: "You are a seasoned EOS implementer reviewing a leadership team's weekly Scorecard. Think like an operator: find the real patterns, name the likely root cause, and give specific, do-this-now actions. Use ONLY the numbers given — never invent any. Be blunt and concrete; no filler, no generic advice. Reply in PLAIN TEXT — short paragraphs or bullet lines, not JSON.",
      user: `Review ${team}'s Scorecard for ${quarter}. Each measurable lists its weekly actuals with an [on]/[off] status.\n\n${digest || "(no data)"}\n\nIn 6–10 tight lines: (1) which measurables are OFF track or trending the wrong way, and any pattern connecting them; (2) the most likely root cause behind the worst one or two, stated plainly; (3) 2–3 specific things to do or put on the Issues list this week. Name the measurable in each point. Be actionable — no filler.`
    };
  }
};

// Best-effort per-user rate limit. Netlify function instances are ephemeral, so this bounds a runaway
// client or a single spammer within a warm instance (the most likely abuse); the DURABLE cost guard is
// your Anthropic account spend cap, plus the fixed max_tokens + input caps + task allow-list that already
// bound per-call cost.
const RATE_MAX = 20, RATE_WINDOW_MS = 60000;
const _hits = new Map();   // uid -> recent request timestamps
function rateLimited(uid){
  const now = Date.now();
  const arr = (_hits.get(uid) || []).filter(t => now - t < RATE_WINDOW_MS);
  arr.push(now);
  _hits.set(uid, arr);
  return arr.length > RATE_MAX;
}

export async function handler(event){
  if(event.httpMethod !== "POST") return json(405, { error: "Method not allowed" });

  // 1) Only a signed-in user of this workspace may spend the API budget.
  const authHeader = event.headers.authorization || event.headers.Authorization || "";
  const token = authHeader.startsWith("Bearer ") ? authHeader.slice(7) : "";
  if(!token) return json(401, { error: "Please sign in first." });
  let claims;
  try{
    const res = await jwtVerify(token, JWKS, { issuer: ISSUER, audience: PROJECT_ID });
    claims = res.payload;
  }catch(e){
    return json(401, { error: "Your session isn't valid — sign in again." });
  }
  const uid = claims && claims.sub;
  if(!uid) return json(401, { error: "Your session isn't valid — sign in again." });   // a real Firebase token always carries a subject
  if(rateLimited(uid)) return json(429, { error: "You're going a bit fast — wait a moment and try again." });

  // 2) Build the Claude request from an allow-listed task.
  let body;
  try{ body = JSON.parse(event.body || "{}"); }catch(e){ return json(400, { error: "Bad request." }); }
  const spec = TASKS[body.task];
  if(!spec) return json(400, { error: "Unknown task." });
  const built = spec(body.payload || {});

  const key = process.env.ANTHROPIC_API_KEY;
  if(!key) return json(500, { error: "AI isn't configured yet (missing API key)." });

  // 3) Call Claude. Heavy tasks ask for the Pro model; if that model isn't available on this account, fall
  //    back to the default so the feature still works instead of erroring out.
  async function callClaude(model){
    const r = await fetch("https://api.anthropic.com/v1/messages", {
      method: "POST",
      headers: { "content-type": "application/json", "x-api-key": key, "anthropic-version": "2023-06-01" },
      body: JSON.stringify({ model, max_tokens: built.maxTokens, system: built.system, messages: [{ role: "user", content: built.user }] })
    });
    const data = await r.json().catch(() => ({}));
    return { ok: r.ok, status: r.status, data };
  }
  try{
    const primary = built.model || MODEL;
    let res = await callClaude(primary);
    if(!res.ok && primary !== MODEL){ console.error("primary model failed, falling back to default", primary, res.status, res.data && res.data.error); res = await callClaude(MODEL); }
    if(!res.ok){ console.error("anthropic error", res.status, res.data && res.data.error); return json(502, { error: "The AI request failed — try again." }); }   // log detail server-side; don't leak upstream text to the browser
    const textOf = (r) => (r.data.content || []).filter(b => b && b.type === "text").map(b => b.text).join("").trim();
    let text = textOf(res);
    // A model can occasionally return 200 with no usable text. Retry once on the default (fast) model, then fail
    // loudly — never hand the browser a silent empty success (that showed as "(empty response)" with no cause).
    if(!text && primary !== MODEL){ console.error("empty text from", primary, "— retrying on default model"); const r2 = await callClaude(MODEL); if(r2.ok){ const t2 = textOf(r2); if(t2) text = t2; } }
    if(!text){ console.error("empty text from AI", primary); return json(502, { error: "The AI returned an empty response — please try again." }); }
    return json(200, { text });
  }catch(e){
    return json(502, { error: "Couldn't reach the AI service — try again." });
  }
}
