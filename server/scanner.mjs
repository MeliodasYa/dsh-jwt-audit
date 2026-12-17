/**
 * JWT misuse & verification scanner for JS/TS and Python (zero external dependencies).
 */
import path from "node:path";

const JS_EXTS = new Set([".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".mts", ".cts"]);

export function isEligibleFile(filePath) {
  const norm = String(filePath || "").toLowerCase();
  if (norm.endsWith(".d.ts") || norm.endsWith(".min.js")) return false;
  const ext = path.extname(norm);
  return JS_EXTS.has(ext) || ext === ".py";
}

function codeLines(text, lang) {
  let src = String(text || "");
  if (lang === "js") src = src.replace(/\/\*[\s\S]*?\*\//g, (m) => m.replace(/[^\n]/g, " "));
  return src.split(/\r?\n/).map((line) => (lang === "js" ? line.replace(/(^|[^:"'`\\])\/\/.*$/, "$1") : line.replace(/(^|\s)#.*$/, "$1")));
}

export function scanText(rawText, fileLabel = "src/auth.ts") {
  const lang = path.extname(String(fileLabel).toLowerCase()) === ".py" ? "py" : "js";
  const rawLines = String(rawText || "").split(/\r?\n/);
  const lines = codeLines(rawText, lang);
  const findings = [];
  const push = (ruleId, severity, i, column, message, fixHint) => {
    findings.push({ ruleId, severity, file: fileLabel, line: i + 1, column: Math.max(1, column + 1), snippet: String(rawLines[i] || "").trim().slice(0, 140), message, fixHint });
  };
  const win = (a, b) => lines.slice(Math.max(0, a), Math.min(lines.length, b)).join("\n");
  const callSlice = (lineIdx, startCol, maxLines = 8) => {
    let depth = 0;
    let started = false;
    let out = "";
    const endLine = Math.min(lines.length, lineIdx + maxLines);
    for (let r = lineIdx; r < endLine; r += 1) {
      const chunk = r === lineIdx ? lines[r].slice(startCol) : "\n" + lines[r];
      for (let c = 0; c < chunk.length; c += 1) {
        const ch = chunk[c];
        out += ch;
        if (ch === "(") { depth += 1; started = true; }
        else if (ch === ")") {
          depth -= 1;
          if (started && depth <= 0) return out;
        }
      }
    }
    return out;
  };

  for (let i = 0; i < lines.length; i += 1) {
    const code = lines[i];
    if (!code.trim()) continue;

    // 1. JWT_DECODE_WITHOUT_VERIFY
    let unverified = false;
    if (lang === "js") {
      const decM = /\bjwt\.decode\s*\(|\bdecodeJwt\s*\(/.exec(code);
      if (decM) {
        unverified = true;
        push("JWT_DECODE_WITHOUT_VERIFY", "CRITICAL", i, decM.index,
          "`jwt.decode()`/`decodeJwt()` only base64-decodes claims without verifying the cryptographic signature.",
          "Use `jwt.verify(token, key, { algorithms: [\"RS256\"] })` or `jwtVerify` instead.");
      }
    } else {
      const pyDec = /\bjwt\.decode\s*\(/.exec(code);
      const pyUnvM = /verify_signature["']?\s*[:=]\s*False|\bjwt\.decode\s*\([^)]*\bverify\s*=\s*False/.exec(code)
        || (pyDec && /verify_signature["']?\s*[:=]\s*False/.test(callSlice(i, pyDec.index)));
      if (pyUnvM) {
        unverified = true;
        const idx = typeof pyUnvM === "object" && pyUnvM ? pyUnvM.index : pyDec.index;
        push("JWT_DECODE_WITHOUT_VERIFY", "CRITICAL", i, idx,
          "`verify_signature=False` / `verify=False` disables signature verification, letting anyone forge arbitrary JWT claims.",
          "Verify signatures with a trusted key and pinned `algorithms=[\"RS256\"]`.");
      }
    }

    // 2. JWT_ALGORITHM_CONFUSION
    const algNoneM = /\balgorithm(?:s)?\s*[:=]\s*\[?\s*["']none["']/i.exec(code);
    if (algNoneM) {
      push("JWT_ALGORITHM_CONFUSION", "CRITICAL", i, algNoneM.index,
        "Algorithm `none` permits unsigned tokens with forged payloads.",
        "Pin an explicit asymmetric/HMAC allowlist such as `[\"RS256\"]` or `[\"ES256\"]`.");
    } else if (lang === "js") {
      const verM = /\bjwt\.verify\s*\(/.exec(code);
      if (verM && !/\balgorithms\s*:/.test(callSlice(i, verM.index))) {
        push("JWT_ALGORITHM_CONFUSION", "CRITICAL", i, verM.index,
          "`jwt.verify()` without an explicit `algorithms` allowlist is vulnerable to RSA/HMAC algorithm confusion.",
          "Pass `{ algorithms: [\"RS256\"], issuer, audience }` as the third argument to `jwt.verify()`.");
      }
    } else if (!unverified) {
      const pyDecM = /\bjwt\.decode\s*\(/.exec(code);
      if (pyDecM && !/\balgorithms\s*=/.test(callSlice(i, pyDecM.index))) {
        push("JWT_ALGORITHM_CONFUSION", "CRITICAL", i, pyDecM.index,
          "`jwt.decode()` without `algorithms=[...]` can accept unexpected signing algorithms.",
          "Pass `algorithms=[\"RS256\"]` (and `issuer`/`audience`) to `jwt.decode()`.");
      }
    }

    // 3. JWT_HARDCODED_SECRET
    const hardM = /\bjwt\.(?:sign|verify|encode|decode)\s*\([^,\n]+,\s*["'`][^"'`\n]{4,}["'`]/.exec(code)
      || /\b(?:JWT_SECRET|jwtSecret|jwt_secret)\s*[:=]\s*["'`][^"'`\n]{4,}["'`]/.exec(code);
    if (hardM) {
      push("JWT_HARDCODED_SECRET", "CRITICAL", i, hardM.index,
        "Hardcoded JWT signing secret in source code lets anyone reading the repo mint valid tokens.",
        "Load signing/verification keys from environment variables or a KMS secret manager.");
    }

    // 4. JWT_NO_EXPIRY
    if (lang === "js") {
      const signM = /\bjwt\.sign\s*\(/.exec(code);
      if (signM && !/\bexpiresIn\b|\bexp\s*:/.test(callSlice(i, signM.index) + "\n" + win(i - 2, i))) {
        push("JWT_NO_EXPIRY", "HIGH", i, signM.index,
          "`jwt.sign()` creates a token without `expiresIn` or `exp`: leaked tokens remain valid forever.",
          "Always set short-lived `expiresIn` (e.g. `\"15m\"`) when signing tokens.");
      }
    } else {
      const encM = /\bjwt\.encode\s*\(/.exec(code);
      if (encM && !/["']exp["']/.test(callSlice(i, encM.index) + "\n" + win(i - 5, i))) {
        push("JWT_NO_EXPIRY", "HIGH", i, encM.index,
          "`jwt.encode()` creates a payload without an `exp` claim: leaked tokens never expire.",
          "Include `\"exp\": datetime.now(timezone.utc) + timedelta(minutes=15)` in the payload.");
      }
    }

    // 5. JWT_IGNORE_EXPIRATION
    const ignM = /\bignoreExpiration\s*:\s*true\b|["']verify_exp["']\s*:\s*False/.exec(code);
    if (ignM) {
      push("JWT_IGNORE_EXPIRATION", "HIGH", i, ignM.index,
        "Disabling JWT expiration checks accepts stolen, expired session tokens indefinitely.",
        "Remove `ignoreExpiration: true` / `\"verify_exp\": False` and refresh short-lived tokens properly.");
    }

    // 6. JWT_STORED_IN_LOCALSTORAGE
    const storeM = /\b(?:localStorage|sessionStorage)\.setItem\s*\([^)]*(?:jwt|token|id_token|access_token)/i.exec(code);
    if (storeM) {
      push("JWT_STORED_IN_LOCALSTORAGE", "MEDIUM", i, storeM.index,
        "Storing JWTs in `localStorage`/`sessionStorage` exposes session credentials to any XSS script.",
        "Store session tokens in `HttpOnly; Secure; SameSite=Lax` cookies instead of Web Storage.");
    }
  }

  return findings;
}
