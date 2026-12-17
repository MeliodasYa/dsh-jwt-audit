import assert from "node:assert/strict";
import test from "node:test";
import { apply as applyPlugin } from "../index.mjs";
import { generate } from "../server/generator.mjs";
import { scanText } from "../server/scanner.mjs";

test("Catches all 6 JWT misuse patterns across JS/TS and Python", () => {
  const js = `
const claims = jwt.decode(token);
const verified = jwt.verify(token, pubKey, { ignoreExpiration: true });
const raw = jwt.sign({ sub: userId }, "plain-dev-secret");
const noneSigned = jwt.verify(token, "", { algorithms: ["none"] });
localStorage.setItem("access_token", raw);
`;
  const jsRules = new Set(scanText(js, "src/auth.ts").map((f) => f.ruleId));
  for (const r of [
    "JWT_DECODE_WITHOUT_VERIFY",
    "JWT_ALGORITHM_CONFUSION",
    "JWT_HARDCODED_SECRET",
    "JWT_NO_EXPIRY",
    "JWT_IGNORE_EXPIRATION",
    "JWT_STORED_IN_LOCALSTORAGE",
  ]) {
    assert.ok(jsRules.has(r), r);
  }

  const py = `
payload = jwt.decode(tok, options={"verify_signature": False})
data = jwt.decode(tok, key)
signed = jwt.encode({"sub": "u1"}, "plain-dev-secret")
old = jwt.decode(tok, key, algorithms=["RS256"], options={"verify_exp": False})
`;
  const pyRules = new Set(scanText(py, "app/auth.py").map((f) => f.ruleId));
  for (const r of [
    "JWT_DECODE_WITHOUT_VERIFY",
    "JWT_ALGORITHM_CONFUSION",
    "JWT_HARDCODED_SECRET",
    "JWT_NO_EXPIRY",
    "JWT_IGNORE_EXPIRATION",
  ]) {
    assert.ok(pyRules.has(r), r);
  }
});

test("Hardened JWT helper generator rejects alg=none and passes self-audit cleanly", () => {
  assert.equal(generate({ input: "alg=none" }).ok, false);
  const res = generate({ input: "alg=RS256 issuer=https://auth.example.com audience=api ttl=15m" });
  assert.equal(res.ok, true);
  assert.ok(res.js.includes("algorithms: [ALG]"));
  assert.ok(res.py.includes("algorithms=[ALG]"));
  assert.equal(scanText(res.js, "jwt.ts").length, 0);
  assert.equal(scanText(res.py, "jwt.py").length, 0);
});

test("Cordis plugin registration enforces ownerAdmission 403/200", async () => {
  const routes = []; const tools = [];
  applyPlugin({
    inject(deps, fn) {
      if (deps.includes("tools")) fn({ tools: { register: (t) => tools.push(t) } });
      if (deps.includes("webServer")) fn({ connection: { admit: () => ({ peer: { principal: { kind: "owner" } } }) }, webServer: { register: (r) => routes.push(r) } });
    },
  });
  assert.equal(tools.length, 2);
  let status = 0;
  const res = { headersSent: false, writeHead(s) { status = s; }, end() {} };
  await routes[0].handler({ url: "/dsh-jwt-audit/api/state", method: "GET" }, res, { principal: { kind: "guest" } });
  assert.equal(status, 403);
  await routes[0].handler({ url: "/dsh-jwt-audit/api/state", method: "GET" }, res, { principal: { kind: "owner" } });
  assert.equal(status, 200);
});
