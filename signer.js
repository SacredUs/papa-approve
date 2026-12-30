// Agent: Claude. G9.1 signer (prototype). Mirrors papa_approval.py:
//   request_sha256 = sha256(canonical(request))
//   challenge      = sha256(canonical({schema:"papa-approval/1", request_sha256, decision}))
// canonical = sorted keys, no whitespace; requests are ASCII-only by schema.
"use strict";
const $ = (id) => document.getElementById(id);
const enc = new TextEncoder();
// One page load = one link. Any later fragment change, or a back/forward restore from the
// page cache, reloads from scratch so an older request can never stay on screen (G9.1 fix
// for the stale-fragment finding, #82 7683185395).
const LOADED_HASH = location.hash;
let retired = false;
function retire() { retired = true; for (const b of ["approve", "reject", "create", "copy"]) if ($(b)) $(b).disabled = true; location.reload(); }
window.addEventListener("hashchange", retire);
window.addEventListener("pageshow", (e) => { if (e.persisted) retire(); });
const current = () => !retired && location.hash === LOADED_HASH;

function b64u(buf) {
  const b = new Uint8Array(buf); let s = "";
  for (const x of b) s += String.fromCharCode(x);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
function b64uDecode(s) {
  if (!/^[A-Za-z0-9_-]*$/.test(s)) throw new Error("bad base64url");
  const t = atob(s.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - s.length % 4) % 4));
  return Uint8Array.from(t, (c) => c.charCodeAt(0));
}
function canonical(v) {
  if (Array.isArray(v)) return "[" + v.map(canonical).join(",") + "]";
  if (v && typeof v === "object")
    return "{" + Object.keys(v).sort().map((k) => JSON.stringify(k) + ":" + canonical(v[k])).join(",") + "}";
  if (typeof v === "number" && !Number.isInteger(v)) throw new Error("float");
  return JSON.stringify(v);
}
async function sha256(bytes) { return new Uint8Array(await crypto.subtle.digest("SHA-256", bytes)); }
const hex = (b) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");

function credJSON(c, kind) {
  const r = c.response, o = { id: c.id, rawId: b64u(c.rawId), type: c.type,
    response: { clientDataJSON: b64u(r.clientDataJSON) }, clientExtensionResults: {},
    authenticatorAttachment: c.authenticatorAttachment || null };
  if (kind === "create") o.response.attestationObject = b64u(r.attestationObject);
  else { o.response.authenticatorData = b64u(r.authenticatorData);
         o.response.signature = b64u(r.signature);
         o.response.userHandle = r.userHandle ? b64u(r.userHandle) : null; }
  return o;
}
function show(obj, title) {
  if (!current()) return fail("This link was replaced. Reload and open the new link.");
  $("envelope").value = JSON.stringify(obj);
  $("resulttitle").textContent = title;
  $("result").hidden = false;
}
function fail(msg) { $("status").textContent = msg; $("status").className = "bad"; }

async function reviewMode(s) {
  const req = s.request;
  if (!req || req.schema !== "papa-approval-request/1") return fail("Not a PAPA approval request.");
  const rsha = hex(await sha256(enc.encode(canonical(req))));
  if (rsha !== s.request_sha256) return fail("Request digest mismatch. Do not approve.");
  $("action").textContent = req.action;
  $("task").textContent = req.task_id || req.fixture_id || req.batch_id || req.latch_sha256 || req.target_request_sha256 || "";
  $("expires").textContent = req.expires_at;
  $("dataclass").textContent = req.data_class;
  $("code").textContent = rsha.slice(0, 8);
  let canApprove = true;
  if (req.action === "result_decision") {
    if (typeof s.output_text === "string") {
      // Display is derived only from the hashed text (the host's canonical JSON), never from
      // unhashed fields such as s.lines; the hash is checked on output_text exactly as given.
      let shown = s.output_text;
      try { shown = JSON.stringify(JSON.parse(s.output_text), null, 2); } catch (e) { /* plain text */ }
      $("output").textContent = shown;
      const ok = hex(await sha256(enc.encode(s.output_text))) === req.output_sha256;
      $("hashcheck").textContent = ok ? "Result text matches the signed digest." : "Result text does NOT match the digest. Do not approve.";
      $("hashcheck").className = ok ? "good" : "bad";
      canApprove = ok;
    } else { $("output").textContent = "(Digest only. Review this result at the PC.)"; canApprove = false; }
  } else if (req.action === "batch_authorize") {
    // v0.4: one approval for one whole Gemma batch. Shown only from the signed request fields.
    if (req.data_class !== "internal-nonsensitive") return fail("Batch request with the wrong data class. Do not approve.");
    $("output").textContent = [
      "Gemma batch: " + req.batch_id,
      "Tasks: " + req.task_count,
      "Task types: " + String(req.task_types).split(",").join(", "),
      "Task list code: " + String(req.tasks_sha256).slice(0, 8),
      "Manifest code: " + String(req.manifest_sha256).slice(0, 8),
      "Window: " + req.window_id,
      "",
      "Approving lets the PC run this one batch once, offline. Results wait for review. Nothing is posted."
    ].join("\n");
  } else { $("output").textContent = canonical(req); }
  if (Date.parse(req.expires_at) <= Date.now()) { fail("This request has expired."); canApprove = false; }
  else $("status").textContent = "Review, then choose.";
  $("approve").disabled = !canApprove;
  const ids = s.credentials || {};
  async function decide(decision, role) {
    if (!ids[role]) return fail("No " + role + " passkey id in the request.");
    const statement = { schema: "papa-approval/1", request_sha256: rsha, decision };
    const challenge = await sha256(enc.encode(canonical(statement)));
    let c;
    try {
      c = await navigator.credentials.get({ publicKey: { challenge, rpId: location.hostname,
        allowCredentials: [{ type: "public-key", id: b64uDecode(ids[role]) }],
        userVerification: "required", timeout: 120000 } });
    } catch (e) { return fail("Cancelled or failed: " + e.name); }
    show({ schema: "papa-approval-envelope/1", request: req, decision, credential: credJSON(c, "get") },
         decision === "approve" ? "Approval ready" : "Rejection ready");
  }
  $("approve").onclick = () => decide("approve", "approve");
  $("reject").onclick = () => decide("reject", "reject");
  $("review").hidden = false;
}

async function registerMode(r) {
  if (r.role !== "approve" && r.role !== "reject") return fail("Bad registration link.");
  const name = r.role === "approve" ? "PAPA APPROVE" : "PAPA REJECT";
  $("regrole").textContent = name;
  $("status").textContent = "Registration (do this only at the PC with the founder present).";
  $("create").onclick = async () => {
    let c;
    try {
      c = await navigator.credentials.create({ publicKey: {
        challenge: b64uDecode(r.challenge), rp: { id: location.hostname, name: "PAPA" },
        user: { id: crypto.getRandomValues(new Uint8Array(16)), name, displayName: name },
        pubKeyCredParams: [{ type: "public-key", alg: -7 }],
        authenticatorSelection: { residentKey: "required", userVerification: "required" },
        attestation: "none", timeout: 120000 } });
    } catch (e) { return fail("Cancelled or failed: " + e.name); }
    show({ role: r.role, label: name, registration: credJSON(c, "create") }, "Passkey created");
  };
  $("register").hidden = false;
}

$("copy").onclick = async () => { try { await navigator.clipboard.writeText($("envelope").value); $("copy").textContent = "Copied"; } catch (e) { $("envelope").select(); } };

(async () => {
  try {
    const m = location.hash.match(/^#(s|reg)=([A-Za-z0-9_-]+)$/);
    if (!m) return fail("Open this page from a PAPA link.");
    const obj = JSON.parse(new TextDecoder().decode(b64uDecode(m[2])));
    if (m[1] === "s") await reviewMode(obj); else await registerMode(obj);
  } catch (e) { fail("Could not read the link: " + e.message); }
})();
