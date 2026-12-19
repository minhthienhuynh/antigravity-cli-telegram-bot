import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { readAccountsRegistry, accountsListText, extractAuthUrl, parsePluginListOutput, parsePluginCredentials, decodePluginLiteral, parseCallbackUrl, buildKeyringPayload } from "../src/usecases/accounts.js";
import { parseCallbackAction, serializeCallbackData } from "../src/router/callback-parser.js";
import { registeredCommands } from "../src/router/commands.js";

function makeFixtureGeminiDir(options: { registry?: object; profiles?: string[] } = {}): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "agy-accounts-test-"));
  if (options.registry) fs.writeFileSync(path.join(dir, "google_accounts.json"), JSON.stringify(options.registry));
  for (const email of options.profiles ?? []) {
    fs.mkdirSync(path.join(dir, "antigravity-cli", "profiles", email), { recursive: true });
  }
  return dir;
}

test("readAccountsRegistry merges google_accounts.json with profile dirs", () => {
  const dir = makeFixtureGeminiDir({ registry: { active: "a@example.com", old: ["b@example.com"] }, profiles: ["a@example.com", "c@example.com", "../escape"] });
  const registry = readAccountsRegistry(dir);
  assert.equal(registry.active, "a@example.com");
  assert.deepEqual(registry.accounts, ["a@example.com", "b@example.com", "c@example.com"]);
});

test("readAccountsRegistry tolerates a missing registry file", () => {
  const dir = makeFixtureGeminiDir({ profiles: ["only@example.com"] });
  const registry = readAccountsRegistry(dir);
  assert.equal(registry.active, null);
  assert.deepEqual(registry.accounts, ["only@example.com"]);
});

test("accountsListText marks the active account", () => {
  const registry = { active: "a@example.com", accounts: ["a@example.com", "b@example.com"] };
  const text = accountsListText(registry);
  assert.match(text, /★ a@example\.com \(active\)/);
  assert.match(text, /b@example\.com/);
});

test("accountsListText explains an empty registry", () => {
  const text = accountsListText({ active: null, accounts: [] });
  assert.match(text, /\/accounts add/);
});

test("extractAuthUrl pulls the Google sign-in URL out of the agy response", () => {
  const response = "Some intro\n👉 [Sign in with Google](https://accounts.google.com/o/oauth2/v2/auth?client_id=abc&redirect_uri=http%3A%2F%2Flocalhost%3A43643%2Fauth%2Fcallback&state=xyz)\n\nSteps";
  assert.equal(extractAuthUrl(response), "https://accounts.google.com/o/oauth2/v2/auth?client_id=abc&redirect_uri=http%3A%2F%2Flocalhost%3A43643%2Fauth%2Fcallback&state=xyz");
  assert.equal(extractAuthUrl("no url here"), null);
});

test("account switch callbacks parse, validate, and round-trip", () => {
  assert.deepEqual(parseCallbackAction("acct:sw:user@example.com"), { kind: "acct", op: "sw", email: "user@example.com" });
  assert.deepEqual(parseCallbackAction("acct:add"), { kind: "acct", op: "add" });
  assert.deepEqual(parseCallbackAction("acct:list"), { kind: "acct", op: "list" });
  assert.deepEqual(parseCallbackAction("acct:sw:not-an-email"), { kind: "noop" });
  assert.deepEqual(parseCallbackAction("acct:sw:..//etc/passwd"), { kind: "noop" });
  assert.equal(serializeCallbackData({ kind: "acct", op: "sw", email: "user@example.com" }), "acct:sw:user@example.com");
  assert.equal(serializeCallbackData({ kind: "acct", op: "add" }), "acct:add");
});

test("/accounts command is registered", () => {
  assert.ok(registeredCommands().includes("/accounts"));
});

test("plugin list output parses into a registry", () => {
  const output = "Saved profiles:\n  ★ [ACTIVE] a@example.com\n    [INACTIVE] b@example.com\n\n";
  const registry = parsePluginListOutput(output);
  assert.equal(registry.active, "a@example.com");
  assert.deepEqual(registry.accounts, ["a@example.com", "b@example.com"]);
  assert.deepEqual(parsePluginListOutput("no accounts here"), { active: null, accounts: [] });
});

test("plugin OAuth literals decode like the plugin does (synthetic fixture)", () => {
  // Synthetic reversed-with-strip client id and plain-reversed secret — same
  // syntax shapes the plugin uses, no real credentials in the repo.
  const source = [
    "const CLIENT_ID = 'moc.tnetnocresuelgoog.sppa.zzz9999-test-id'.replace(/\\s/g, '').split('').reverse().join('');",
    "const CLIENT_SECRET = 'TERCES_ZZZ'.split('').reverse().join('');",
  ].join("\n");
  assert.equal(decodePluginLiteral("moc.tnetnocresuelgoog.sppa.zzz9999-test-id", true), "di-tset-9999zzz.apps.googleusercontent.com");
  assert.equal(decodePluginLiteral("TERCES_ZZZ", false), "ZZZ_SECRET");
  const cred = parsePluginCredentials(source);
  assert.ok(cred);
  assert.equal(cred!.clientId, "di-tset-9999zzz.apps.googleusercontent.com");
  assert.equal(cred!.clientSecret, "ZZZ_SECRET");
  assert.equal(parsePluginCredentials("const CLIENT_ID = 'short'"), null);
});

test("callback URL validation for /code", () => {
  const parsed = parseCallbackUrl("http://localhost:34369/auth/callback?code=abc&state=xyz");
  assert.ok(parsed);
  assert.equal(parsed.code, "abc");
  assert.equal(parsed.port, 34369);
  assert.equal(parseCallbackUrl("http://localhost/auth/callback"), null); // no code
  assert.equal(parseCallbackUrl("https://evil.com/auth/callback?code=abc"), null);
  assert.equal(parseCallbackUrl("not a url"), null);
  assert.equal(parseCallbackUrl("http://localhost:45001/auth/callback?code=x").port, 45001);
});

test("keyring payload builds from a profile token, keeping keyring-only fields", () => {
  const profile = JSON.stringify({ token: { access_token: "at2", token_type: "Bearer", refresh_token: "rt2", expiry: "2026-12-04T03:00:00Z" }, auth_method: "consumer", oauth_client_id: "cid" });
  const base = JSON.stringify({ token: { access_token: "at1", token_type: "Bearer", refresh_token: "rt1", expiry: "2026-12-04T02:00:00Z", expires_in: 3599 }, auth_method: "consumer", id_token_email: "a@example.com", writer_id: "W1" });
  const payload = JSON.parse(buildKeyringPayload(profile, "b@example.com", base));
  assert.equal(payload.token.access_token, "at2"); // profile token wins
  assert.equal(payload.token.refresh_token, "rt2");
  assert.equal(payload.token.expires_in, 3599); // keyring-only field preserved
  assert.equal(payload.id_token_email, "b@example.com");
  assert.equal(payload.writer_id, "W1");
  assert.equal(payload.auth_method, "consumer");
});

test("keyring payload works without a base payload (fresh keyring)", () => {
  const profile = JSON.stringify({ token: { access_token: "at", refresh_token: "rt" } });
  const payload = JSON.parse(buildKeyringPayload(profile, "a@example.com", null));
  assert.equal(payload.token.access_token, "at");
  assert.equal(payload.id_token_email, "a@example.com");
  assert.equal(payload.writer_id, "agy-telegram");
});
