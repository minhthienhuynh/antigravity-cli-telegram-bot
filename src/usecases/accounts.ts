import { execFile, spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { runAgyCommand } from "../agy-runner.js";
import { getUsageQuotaDirect } from "../pty-runner.js";
import type { AppContext } from "../context.js";
import type { ChatId } from "../types.js";

/**
 * Google-account management via the `/accounts` slash command provided by the
 * agy-accounts plugin (https://github.com/billythekidz/agy-accounts, MIT) —
 * must be installed under `~/.gemini/config/plugins/agy-accounts/`. It keeps
 * one profile per account under `~/.gemini/antigravity-cli/profiles/<email>/`
 * and its own registry in `~/.gemini/google_accounts.json` ({ active, old }).
 *
 * Two execution paths:
 *  - Preferred: the plugin's own CLI (`node <plugin>/index.js ...`) —
 *    deterministic, sub-100 ms, burns no AGY quota. Verified headless on this
 *    deployment (token files on disk, no keyring).
 *  - Fallback: `agy --print "/accounts ..."` when the plugin CLI is missing.
 *
 * IMPORTANT (verified 2026-12-04 on this host): agy reads its OAuth token from
 * the OS keyring (org.freedesktop.secrets, item service=gemini /
 * username=antigravity) — the token FILES are not what agy uses, and the
 * plugin's `set` only writes files. Every account change therefore MUST be
 * followed by a keyring mirror (`secret-tool store`), otherwise agy keeps
 * running as the previous account. See mirrorProfileTokenToKeyring().
 *
 * Switching only changes disk/keyring state: each bot turn spawns a fresh
 * `agy` process, so the next turn automatically picks up the new account
 * token. Running turns keep their in-memory token and finish unaffected.
 */

const GEMINI_DIR = path.join(os.homedir(), ".gemini");
const REGISTRY_FILE = path.join(GEMINI_DIR, "google_accounts.json");
const PROFILES_DIR = path.join(GEMINI_DIR, "antigravity-cli", "profiles");
const ACTIVE_TOKEN_FILE = path.join(GEMINI_DIR, "antigravity-cli", "antigravity-oauth-token");
const ACTIVE_CREDS_FILE = path.join(GEMINI_DIR, "oauth_creds.json");

const SAFE_EMAIL = /^[\w.+-]+@[\w.-]+$/;
const AGY_ACCOUNTS_TIMEOUT_MS = 180_000;
const PLUGIN_LIST_TIMEOUT_MS = 15_000;
const PLUGIN_ADD_CAPTURE_MS = 25_000;

// ─── Registry (file-based ground truth) ──────────────────────────────────────

export interface AgyAccountsRegistry {
  active: string | null;
  accounts: string[];
}

function safeReadJson(file: string): Record<string, unknown> | null {
  try {
    const parsed: unknown = JSON.parse(fs.readFileSync(file, "utf8"));
    return parsed && typeof parsed === "object" ? (parsed as Record<string, unknown>) : null;
  } catch {
    return null;
  }
}

/** Reads agy's own account registry; never writes anything. */
export function readAccountsRegistry(geminiDir: string = GEMINI_DIR): AgyAccountsRegistry {
  const registryFile = path.join(geminiDir, "google_accounts.json");
  const profilesDir = path.join(geminiDir, "antigravity-cli", "profiles");
  const doc = safeReadJson(registryFile);
  const active = typeof doc?.active === "string" ? (doc.active as string) : null;
  const old = Array.isArray(doc?.old) ? (doc.old as unknown[]).filter((v): v is string => typeof v === "string") : [];
  const accounts = new Set<string>([...(active ? [active] : []), ...old]);

  // Profile dirs are the ground truth for saved logins; merge them in.
  try {
    for (const entry of fs.readdirSync(profilesDir, { withFileTypes: true })) {
      if (entry.isDirectory() && SAFE_EMAIL.test(entry.name)) accounts.add(entry.name);
    }
  } catch {
    // No profiles dir yet — registry only.
  }
  return { active: active && SAFE_EMAIL.test(active) ? active : null, accounts: [...accounts].sort() };
}

/** True when the profile dir for the email exists (i.e. a saved login). */
export function hasProfile(email: string): boolean {
  if (!SAFE_EMAIL.test(email)) return false;
  try {
    return fs.statSync(path.join(PROFILES_DIR, email)).isDirectory();
  } catch {
    return false;
  }
}

function accountsPrompt(command: string): string[] {
  return ["--print", command, "--output-format", "text", "--dangerously-skip-permissions"];
}

/** Runs a native `/accounts ...` command and returns the response text (fallback path). */
export async function runAccountsAgy(context: AppContext, command: string): Promise<string> {
  const output = await runAgyCommand(context.config.agy, accountsPrompt(command), AGY_ACCOUNTS_TIMEOUT_MS);
  // `--output-format text` prints the response; strip any JSON wrapper defensively.
  const trimmed = output.trim();
  if (trimmed.startsWith("{")) {
    try {
      const doc = JSON.parse(trimmed) as { response?: string };
      if (typeof doc.response === "string") return doc.response.trim();
    } catch {
      // Fall through — return raw output.
    }
  }
  return trimmed;
}

/** Extracts the Google sign-in URL from an `/accounts add` response. */
export function extractAuthUrl(response: string): string | null {
  const match = response.match(/https:\/\/accounts\.google\.com\/o\/oauth2\/v2\/auth\?\S+/);
  return match ? match[0].replace(/\)\*?\*?$/, "") : null;
}

// ─── Keyring mirror (agy's real token source) ────────────────────────────────

const SECRET_TOOL = "secret-tool";
const KEYRING_ATTRS = ["service", "gemini", "username", "antigravity"];
const KEYRING_LABEL = "antigravity";

function runSecretTool(args: string[], stdin?: string, timeoutMs = 10_000): Promise<string> {
  return new Promise((resolve, reject) => {
    const child = spawn(SECRET_TOOL, args, { stdio: stdin !== undefined ? ["pipe", "pipe", "pipe"] : ["ignore", "pipe", "pipe"] });
    let stdout = "";
    let stderr = "";
    let settled = false;
    const finish = (err: Error | null): void => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (err && !stdout) reject(new Error(err.message.slice(0, 200)));
      else resolve(stdout);
    };
    const timer = setTimeout(() => { child.kill("SIGKILL"); finish(new Error("secret-tool timeout")); }, timeoutMs);
    child.stdout?.on("data", (c: Buffer) => { stdout += c.toString(); });
    child.stderr?.on("data", (c: Buffer) => { stderr += c.toString(); });
    child.on("error", (e) => finish(e));
    child.on("close", () => finish(stderr && !stdout ? new Error(stderr) : null));
    if (stdin !== undefined) {
      child.stdin?.write(stdin);
      child.stdin?.end();
    }
  });
}

/** Reads the agy token payload from the OS keyring, or null when unavailable. */
export async function readKeyringToken(): Promise<string | null> {
  try {
    const out = (await runSecretTool(["lookup", ...KEYRING_ATTRS])).trim();
    return out ? out : null;
  } catch {
    return null;
  }
}

/** Builds the keyring payload for a profile token (pure, testable). */
export function buildKeyringPayload(profileTokenJson: string, email: string, basePayload?: string | null): string {
  let profile: Record<string, unknown> = {};
  let base: Record<string, unknown> = {};
  try { profile = JSON.parse(profileTokenJson) as Record<string, unknown>; } catch { /* empty */ }
  try { base = basePayload ? (JSON.parse(basePayload) as Record<string, unknown>) : {}; } catch { /* empty */ }
  const baseToken = (base.token && typeof base.token === "object" ? base.token : {}) as Record<string, unknown>;
  const profileToken = (profile.token && typeof profile.token === "object" ? profile.token : {}) as Record<string, unknown>;
  const token = {
    access_token: profileToken.access_token ?? baseToken.access_token ?? "",
    token_type: profileToken.token_type ?? baseToken.token_type ?? "Bearer",
    refresh_token: profileToken.refresh_token ?? baseToken.refresh_token ?? "",
    expiry: profileToken.expiry ?? baseToken.expiry ?? "",
    expires_in: baseToken.expires_in ?? 3599,
  };
  return JSON.stringify({
    token,
    auth_method: profile.auth_method ?? base.auth_method ?? "consumer",
    id_token_email: email,
    writer_id: base.writer_id ?? "agy-telegram",
  });
}

/**
 * Writes a token payload into the OS keyring (the source agy actually reads).
 * Returns true on success; callers degrade gracefully when false.
 */
export async function storeKeyringToken(payloadJson: string): Promise<boolean> {
  try {
    await runSecretTool(["store", `--label=${KEYRING_LABEL}`, ...KEYRING_ATTRS], payloadJson, 15_000);
    return true;
  } catch {
    return false;
  }
}

/**
 * Mirrors a profile's token into the OS keyring so agy actually runs as that
 * account. The plugin's `set` alone only writes files — without this mirror
 * agy keeps the previous account (verified on this host).
 */
export async function mirrorProfileTokenToKeyring(email: string): Promise<boolean> {
  const tokenFile = path.join(PROFILES_DIR, email, "antigravity-oauth-token");
  let profileJson: string;
  try {
    profileJson = fs.readFileSync(tokenFile, "utf8");
  } catch {
    return false;
  }
  const base = await readKeyringToken();
  return storeKeyringToken(buildKeyringPayload(profileJson, email, base));
}

// ─── Plugin CLI (preferred fast path) ────────────────────────────────────────

/** Resolves the installed agy-accounts plugin CLI, or null. */
export function resolvePluginCli(): string | null {
  const candidate = process.env.AGY_ACCOUNTS_PLUGIN
    || path.join(GEMINI_DIR, "config", "plugins", "agy-accounts", "index.js");
  try {
    return fs.existsSync(candidate) ? candidate : null;
  } catch {
    return null;
  }
}

function runPluginCli(pluginJs: string, args: string[], timeoutMs = PLUGIN_LIST_TIMEOUT_MS): Promise<string> {
  return new Promise((resolve, reject) => {
    execFile("node", [pluginJs, ...args], { timeout: timeoutMs }, (err, stdout, stderr) => {
      if (err && !stdout) reject(new Error((stderr || String(err)).slice(0, 300)));
      else resolve(stdout ?? "");
    });
  });
}

/** Parses `★ [ACTIVE] email` / `[INACTIVE] email` lines from the plugin's `list` output. */
export function parsePluginListOutput(output: string): AgyAccountsRegistry {
  const active = output.match(/★\s*\[ACTIVE\]\s*([\w.+-]+@[\w.-]+)/)?.[1] ?? null;
  const accounts = [...new Set(
    [...output.matchAll(/\[(?:ACTIVE|INACTIVE)\]\s*([\w.+-]+@[\w.-]+)/g)].map((m) => m[1]),
  )];
  return { active: active && SAFE_EMAIL.test(active) ? active : null, accounts };
}

/**
 * Switches the active account. Preferred: the plugin CLI (fast, no AGY quota).
 * Fallback: `agy --print "/accounts set <email>"`. Either way, the profile's
 * token is mirrored into the OS keyring afterwards — agy reads the keyring,
 * not the files, so without the mirror it would keep the previous account.
 */
export async function switchAccount(context: AppContext, email: string): Promise<string> {
  if (!SAFE_EMAIL.test(email)) throw new Error(`Unsafe account identifier: ${email}`);
  const plugin = resolvePluginCli();
  let response: string;
  if (plugin) {
    response = (await runPluginCli(plugin, ["set", email], 30_000)).trim() || "Switched.";
  } else {
    response = await runAccountsAgy(context, `/accounts set ${email}`);
  }
  const mirrored = await mirrorProfileTokenToKeyring(email);
  if (!mirrored) {
    response += "\n⚠️ Keyring mirror failed — agy may keep the previous account.";
  }
  return response;
}

/** Removes a saved profile (caller enforces the `confirm` and active-account guards). */
export async function removeAccount(context: AppContext, email: string): Promise<string> {
  if (!SAFE_EMAIL.test(email)) throw new Error(`Unsafe account identifier: ${email}`);
  const plugin = resolvePluginCli();
  if (plugin) {
    const out = await runPluginCli(plugin, ["remove", email], 30_000);
    return out.trim() || "Removed.";
  }
  return runAccountsAgy(context, `/accounts remove ${email}`);
}

/**
 * Starts the add-account flow and returns the auth URL. The plugin CLI spawns
 * its redirect daemon and prints the URL — we spawn it detached, capture the
 * URL from stdout and leave the process running so the daemon stays alive to
 * receive the browser callback. Falls back to `agy --print "/accounts add"`.
 */
export async function addAccount(context: AppContext): Promise<{ response: string; authUrl: string | null }> {
  const plugin = resolvePluginCli();
  if (plugin) {
    const captured = await new Promise<{ stdout: string; timedOut: boolean }>((resolve) => {
      let stdout = "";
      let settled = false;
      const child = spawn("node", [plugin, "add"], { stdio: ["ignore", "pipe", "pipe"], detached: true });
      child.stdout?.on("data", (chunk: Buffer) => { stdout += chunk.toString(); });
      child.on("error", () => { if (!settled) { settled = true; resolve({ stdout, timedOut: false }); } });
      child.on("close", () => { if (!settled) { settled = true; resolve({ stdout, timedOut: false }); } });
      setTimeout(() => { if (!settled) { settled = true; child.unref(); resolve({ stdout, timedOut: true }); } }, PLUGIN_ADD_CAPTURE_MS);
    });
    const authUrl = extractAuthUrl(captured.stdout);
    if (authUrl) return { response: captured.stdout, authUrl };
    // Daemon exited too early or output shape changed — fall through to agy.
  }
  const response = await runAccountsAgy(context, "/accounts add");
  return { response, authUrl: extractAuthUrl(response) };
}

// ─── Manual code exchange (/code) ────────────────────────────────────────────

interface PluginOAuthClient { clientId: string; clientSecret: string }

/**
 * Recreates the plugin's own decoding for its obfuscated OAuth literals —
 * `'<reversed-with-spaces>'.replace(/\s/g, '').split('').reverse().join('')`
 * (or plain reverse when no `\s` strip is present). The credentials are read
 * from the installed plugin at runtime, never hardcoded in this repo.
 */
export function decodePluginLiteral(raw: string, hasWhitespaceStrip: boolean): string {
  const cleaned = hasWhitespaceStrip ? raw.replace(/\s/g, "") : raw;
  return cleaned.split("").reverse().join("");
}

/** Extracts the plugin's Google OAuth client credentials from its source file. */
export function parsePluginCredentials(pluginSource: string): PluginOAuthClient | null {
  const grab = (name: string): { literal: string; line: string } | null => {
    const line = pluginSource.match(new RegExp(`const\\s+${name}\\s*=[^\\n]*`))?.[0];
    const literal = line?.match(/'([^']+)'/)?.[1];
    return line && literal ? { literal, line } : null;
  };
  const id = grab("CLIENT_ID");
  const secret = grab("CLIENT_SECRET");
  if (!id || !secret) return null;
  const hasStrip = (snippet: string): boolean => /replace\s*\(\s*\/\s*\\s\s*\/\s*,/.test(snippet) || /replace\s*\(\s*\/\\s\//.test(snippet);
  const clientId = decodePluginLiteral(id.literal, hasStrip(id.line));
  const clientSecret = decodePluginLiteral(secret.literal, hasStrip(secret.line));
  if (!/^(?:\d+-)?[\w-]+\.apps\.googleusercontent\.com$|^\d+-[\w-]+$/.test(clientId) || !clientSecret) return null;
  return { clientId, clientSecret };
}

/** Validates a pasted localhost callback URL and extracts code + port. */
export function parseCallbackUrl(callbackUrl: string): { code: string; port: number } | null {
  try {
    const u = new URL(callbackUrl.trim());
    if (u.hostname !== "localhost" || !u.pathname.includes("/auth/callback")) return null;
    const code = u.searchParams.get("code");
    if (!code) return null;
    const port = Number(u.port) || 45001;
    return { code, port };
  } catch {
    return null;
  }
}

interface TokenExchangeResponse {
  access_token?: string;
  refresh_token?: string;
  id_token?: string;
  token_type?: string;
  expires_in?: number;
  scope?: string;
  error?: string;
  error_description?: string;
}

/**
 * Completes the phone-browser path: the user opened the auth URL on another
 * device, Google redirected to http://localhost:<port>/auth/callback which
 * failed there; the user pastes that failed URL and we exchange the code here
 * using the plugin's own OAuth client (read from the installed plugin). Writes
 * the profile + active token files and updates the registry — the same
 * artifacts the plugin itself produces.
 */
export async function completeManualCode(context: AppContext, callbackUrl: string): Promise<{ ok: boolean; detail: string; email?: string }> {
  const parsed = parseCallbackUrl(callbackUrl);
  if (!parsed) return { ok: false, detail: "That does not look like a Google callback URL (?code=… on localhost/auth/callback)." };

  const pluginJs = resolvePluginCli();
  const clients: PluginOAuthClient[] = [];
  if (pluginJs) {
    try {
      const source = fs.readFileSync(pluginJs, "utf8");
      const primary = parsePluginCredentials(source);
      if (primary) clients.push(primary);
      // Legacy pair as fallback attempt.
      const legacyId = source.match(/const\s+LEGACY_CLIENT_ID\s*=\s*'([^']+)'/)?.[1];
      const legacySecret = source.match(/const\s+LEGACY_CLIENT_SECRET\s*=\s*'([^']+)'/)?.[1];
      if (legacyId && legacySecret) {
        const id = decodePluginLiteral(legacyId, true);
        const secret = decodePluginLiteral(legacySecret, false);
        if (/^[\w-]+$/.test(id) && secret) clients.push({ clientId: id, clientSecret: secret });
      }
    } catch {
      // Fall through — no plugin credentials available.
    }
  }
  if (clients.length === 0) return { ok: false, detail: "agy-accounts plugin not found — cannot exchange the code. Install the plugin first." };

  const redirectUri = `http://localhost:${parsed.port}/auth/callback`;
  let lastError = "";
  for (const client of clients) {
    const body = new URLSearchParams({
      client_id: client.clientId,
      client_secret: client.clientSecret,
      code: parsed.code,
      grant_type: "authorization_code",
      redirect_uri: redirectUri,
    });
    let doc: TokenExchangeResponse;
    try {
      const resp = await fetch("https://oauth2.googleapis.com/token", {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: body.toString(),
      });
      doc = (await resp.json()) as TokenExchangeResponse;
    } catch (e) {
      lastError = String(e).slice(0, 200);
      continue;
    }
    if (!doc.access_token || !doc.refresh_token) {
      lastError = doc.error_description || doc.error || "HTTP exchange failed";
      continue;
    }

    const expiresIn = Number(doc.expires_in ?? 3600);
    let email: string | null = null;
    try {
      const payload = JSON.parse(Buffer.from((doc.id_token ?? "").split(".")[1] ?? "", "base64").toString("utf8")) as { email?: string };
      email = payload.email ?? null;
    } catch {
      // Profile dir without email is still usable.
    }

    const activeToken = {
      token: {
        access_token: doc.access_token,
        token_type: doc.token_type ?? "Bearer",
        refresh_token: doc.refresh_token,
        expiry: new Date(Date.now() + expiresIn * 1000).toISOString(),
      },
      auth_method: "consumer",
      oauth_client_id: client.clientId,
    };
    const creds = {
      access_token: doc.access_token,
      scope: String(doc.scope ?? ""),
      token_type: doc.token_type ?? "Bearer",
      id_token: doc.id_token ?? "",
      expiry_date: Date.now() + expiresIn * 1000,
      refresh_token: doc.refresh_token,
      oauth_client_id: client.clientId,
    };

    try {
      const profileDir = path.join(PROFILES_DIR, email ?? `manual-${Date.now()}`);
      fs.mkdirSync(profileDir, { recursive: true });
      fs.writeFileSync(path.join(profileDir, "antigravity-oauth-token"), JSON.stringify(activeToken, null, 2));
      fs.writeFileSync(path.join(profileDir, "oauth_creds.json"), JSON.stringify(creds, null, 2));
      fs.mkdirSync(path.dirname(ACTIVE_TOKEN_FILE), { recursive: true });
      fs.writeFileSync(ACTIVE_TOKEN_FILE, JSON.stringify(activeToken, null, 2));
      fs.writeFileSync(ACTIVE_CREDS_FILE, JSON.stringify(creds, null, 2));

      // Update agy's registry: new active, previous active demoted to old.
      const registry = safeReadJson(REGISTRY_FILE) as { active?: string; old?: string[] } | null;
      const prevActive = typeof registry?.active === "string" ? registry.active : null;
      const old = new Set([...(Array.isArray(registry?.old) ? (registry!.old as string[]) : []), ...(prevActive && prevActive !== email ? [prevActive] : [])]);
      if (email) old.delete(email);
      fs.writeFileSync(REGISTRY_FILE, JSON.stringify({ active: email ?? prevActive, old: [...old] }, null, 2));
      // Mirror the new token into the OS keyring — agy's real token source.
      await storeKeyringToken(buildKeyringPayload(JSON.stringify(activeToken), email ?? prevActive ?? "", await readKeyringToken()));
      return { ok: true, detail: email ? `Signed in as ${email}` : "Signed in", email: email ?? undefined };
    } catch (e) {
      return { ok: false, detail: `Token exchanged but saving failed: ${String(e).slice(0, 200)}` };
    }
  }
  return { ok: false, detail: `Token exchange failed: ${lastError.slice(0, 200)}` };
}

// ─── Per-account quota probe (/accounts quotaall) ────────────────────────────

/** True when at least one AGY job is active anywhere. */
export function hasActiveAgyJobs(context: AppContext): boolean {
  if (context.queue?.isBusy()) return true;
  for (const key of context.controllers.keys()) {
    if (key.startsWith("prompt:") || key.startsWith("custom:")) return true;
  }
  return false;
}

export interface ProfileQuotaResult {
  email: string;
  ok: boolean;
  html?: string;
  detail?: string;
  cached?: boolean;
  cachedAt?: number;
}

const QUOTA_CACHE_TTL_MS = 5 * 60_000;
const quotaCache = new Map<string, { html: string; at: number }>();

/** Drops cached quota results (e.g. after adding/removing an account). */
export function clearQuotaCache(): void {
  quotaCache.clear();
}

/**
 * Probes quota for every saved profile by temporarily installing that
 * profile's token into the OS keyring (the source agy actually reads —
 * file tokens are ignored by agy, so only the keyring matters), running
 * `agy --print /quota --output-format json`, and restoring afterwards.
 * The restore is driven by the registry's active account (ground truth), not
 * by a snapshot — that way a probe can never leave the keyring stuck on the
 * last probed account. Sequential — swaps are not concurrency-safe.
 * Caller must ensure AGY is idle.
 */
export async function quotaAllProfiles(context: AppContext): Promise<ProfileQuotaResult[]> {
  const registry = readAccountsRegistry();
  const results: ProfileQuotaResult[] = [];
  const restoreActive = async (): Promise<void> => {
    if (registry.active) await mirrorProfileTokenToKeyring(registry.active);
  };
  if ((await readKeyringToken()) === null) {
    return registry.accounts.map((email) => ({
      email,
      ok: false,
      detail: "Keyring unavailable — the probe swaps the keyring token and cannot run.",
    }));
  }
  const keyringBase = await readKeyringToken();
  for (const email of registry.accounts) {
    const cached = quotaCache.get(email);
    if (cached && Date.now() - cached.at < QUOTA_CACHE_TTL_MS) {
      results.push({ email, ok: true, html: cached.html, cached: true, cachedAt: cached.at });
      continue;
    }
    const tokenFile = path.join(PROFILES_DIR, email, "antigravity-oauth-token");
    if (!fs.existsSync(tokenFile)) {
      results.push({ email, ok: false, detail: "No saved token file in profile." });
      continue;
    }
    let profileJson: string;
    try {
      profileJson = fs.readFileSync(tokenFile, "utf8");
    } catch (e) {
      results.push({ email, ok: false, detail: (e as Error).message.slice(0, 200) });
      continue;
    }
    const stored = await storeKeyringToken(buildKeyringPayload(profileJson, email, keyringBase));
    if (!stored) {
      results.push({ email, ok: false, detail: "Keyring store failed." });
      continue;
    }
    try {
      const html = await getUsageQuotaDirect(context.config.agy, { timeoutMs: 45_000 });
      quotaCache.set(email, { html, at: Date.now() });
      results.push({ email, ok: true, html });
    } catch (e) {
      results.push({ email, ok: false, detail: (e as Error).message.slice(0, 200) });
    } finally {
      await restoreActive();
    }
  }
  return results;
}

/** Formats quota probe results as one HTML block. */
export function formatQuotaResults(results: ProfileQuotaResult[]): string {
  return results.map((r) => {
    const cacheNote = r.cached && r.cachedAt
      ? ` · <i>cached ${Math.max(1, Math.round((Date.now() - r.cachedAt) / 60_000))}m ago</i>`
      : "";
    const head = `👤 <b>${r.email}</b>${r.ok ? cacheNote : " — ⚠️ probe failed"}`;
    if (!r.ok) return `${head}\n${(r.detail ?? "").slice(0, 200)}`;
    return `${head}\n${r.html ?? ""}`;
  }).join("\n\n");
}

// ─── Command handlers ────────────────────────────────────────────────────────

/** Active account email — cheap (reads the registry file, never spawns agy). */
export function activeAccountEmail(): string | null {
  return readAccountsRegistry().active;
}

/** Single-line account summary used by the /accounts command. */
export function accountsListText(registry: AgyAccountsRegistry): string {
  if (registry.accounts.length === 0) {
    return "No Google accounts saved yet.\nUse /accounts add to log a new account in.";
  }
  const lines = registry.accounts.map((email) =>
    email === registry.active ? `★ ${email} (active)` : `  ${email}`,
  );
  return `Google accounts:\n${lines.join("\n")}`;
}

/** Shared handler for /accounts — list (with switch keyboard) or subcommands. */
export async function handleAccountsCommand(
  context: AppContext,
  chatId: ChatId,
  args: string[],
  replyFn: (text: string, markup?: unknown) => Promise<void>,
  listReplyFn: (text: string, markup: unknown) => Promise<void>,
): Promise<void> {
  const sub = args[0]?.toLowerCase().trim();

  if (!sub || sub === "list") {
    const registry = readAccountsRegistry();
    const { accountsKeyboard } = await import("../ui/inline-keyboards.js");
    await listReplyFn(accountsListText(registry), accountsKeyboard(registry.accounts, registry.active));
    return;
  }

  if (sub === "set" || sub === "switch") {
    const email = args.slice(1).join(" ").trim();
    if (!SAFE_EMAIL.test(email)) {
      await replyFn("Usage: /accounts set <email>", undefined);
      return;
    }
    const busy = hasActiveAgyJobs(context);
    if (busy) await replyFn("ℹ️ AGY is mid-task — running turns keep the old account; new turns use the new one.", undefined);
    await replyFn(`Switching to ${email}…`, undefined);
    try {
      const response = await switchAccount(context, email);
      await replyFn(`✅ ${response.slice(0, 600)}`, undefined);
    } catch (error) {
      await replyFn(`❌ Switch failed: ${(error as Error).message.slice(0, 300)}`, undefined);
    }
    return;
  }

  if (sub === "add") {
    await replyFn("🔑 Starting Google sign-in…", undefined);
    try {
      const { response, authUrl } = await addAccount(context);
      if (!authUrl) {
        await replyFn(`❌ Could not start sign-in:\n${response.slice(0, 400)}`, undefined);
        return;
      }
      await replyFn(
        [
          "Open this link and complete the Google sign-in:",
          "",
          authUrl,
          "",
          "⚠️ The redirect goes to http://localhost:PORT/auth/callback on the server running the bot.",
          "• Browser on the same host (or SSH tunnel for that port): sign-in completes automatically.",
          "• Browser on your phone: the redirect page fails — that is expected. Copy the failed URL from the address bar (it contains ?code=…) and send it here with /code <url>.",
        ].join("\n"),
        undefined,
      );
    } catch (error) {
      await replyFn(`❌ Sign-in failed: ${(error as Error).message.slice(0, 300)}`, undefined);
    }
    return;
  }

  if (sub === "remove") {
    const email = args.slice(1).join(" ").trim();
    if (!SAFE_EMAIL.test(email)) {
      await replyFn("Usage: /accounts remove <email> confirm", undefined);
      return;
    }
    if (args[args.length - 1]?.toLowerCase() !== "confirm") {
      await replyFn(`⚠️ This deletes the saved profile for ${email}.\nRepeat with \`confirm\` as the last argument to proceed.`, undefined);
      return;
    }
    if (email === readAccountsRegistry().active) {
      await replyFn("❌ Cannot remove the active account. Switch to another account first.", undefined);
      return;
    }
    try {
      const response = await removeAccount(context, email);
      clearQuotaCache();
      await replyFn(`🗑️ ${response.slice(0, 400)}`, undefined);
    } catch (error) {
      await replyFn(`❌ Remove failed: ${(error as Error).message.slice(0, 300)}`, undefined);
    }
    return;
  }

  if (sub === "quotaall" || sub === "quotas" || sub === "quota") {
    if (hasActiveAgyJobs(context)) {
      await replyFn("❌ AGY is busy — the quota probe swaps the keyring token and must not run mid-task. Try again when idle.", undefined);
      return;
    }
    await replyFn("📊 Checking quotas of all accounts… (~3-5s per account)", undefined);
    try {
      const results = await quotaAllProfiles(context);
      if (!results.length) {
        await replyFn("No saved accounts to probe.", undefined);
        return;
      }
      await replyFn(`📊 <b>Account quotas (remaining):</b>\n\n${formatQuotaResults(results)}`, undefined);
    } catch (error) {
      await replyFn(`❌ Quota probe failed: ${(error as Error).message.slice(0, 300)}`, undefined);
    }
    return;
  }

  await replyFn(
    [
      "<b>Usage:</b>",
      "• <code>/accounts</code> — list saved accounts (tap to switch)",
      "• <code>/accounts set &lt;email&gt;</code> — switch active account",
      "• <code>/accounts add</code> — start Google sign-in for a new account",
      "• <code>/code &lt;callback-url&gt;</code> — finish phone sign-in (paste the failed redirect URL)",
      "• <code>/accounts remove &lt;email&gt; confirm</code> — delete a saved profile",
      "• <code>/accounts quotaall</code> — quota of every saved account",
    ].join("\n"),
    undefined,
  );
}

/** Handler for /code — completes the phone-browser sign-in path. */
export async function handleCodeCommand(
  context: AppContext,
  chatId: ChatId,
  args: string[],
  replyFn: (text: string) => Promise<void>,
): Promise<void> {
  const url = args.join(" ").trim();
  if (!url) {
    await replyFn("Usage: /code <the failed localhost callback URL that contains ?code=…>");
    return;
  }
  await replyFn("🔑 Exchanging the authorization code…");
  try {
    const result = await completeManualCode(context, url);
    await replyFn(result.ok ? `✅ ${result.detail}\n\nNew turns now use this account.` : `❌ ${result.detail}`);
  } catch (error) {
    await replyFn(`❌ ${(error as Error).message.slice(0, 300)}`);
  }
}
