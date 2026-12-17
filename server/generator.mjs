/**
 * Hardened JWT issue/verify helper generator for Node.js (jsonwebtoken) & Python (PyJWT).
 */
const ALLOWED_ALGS = new Set(["RS256", "RS384", "RS512", "ES256", "ES384", "PS256", "EdDSA", "HS256"]);

function ttlToSeconds(ttl) {
  const m = /^(\d+)\s*([smhd])$/i.exec(String(ttl || "").trim());
  if (!m) return 900;
  const n = Number(m[1]);
  const unit = m[2].toLowerCase();
  if (unit === "s") return n;
  if (unit === "m") return n * 60;
  if (unit === "h") return n * 3600;
  return n * 86400;
}

export function generate({ input = "" } = {}) {
  const cfg = {
    alg: "RS256",
    issuer: "https://auth.example.com",
    audience: "api",
    ttl: "15m",
  };

  for (const token of String(input || "").trim().split(/\s+/).filter(Boolean)) {
    const eq = token.indexOf("=");
    if (eq <= 0) continue;
    const k = token.slice(0, eq).trim().toLowerCase();
    const v = token.slice(eq + 1).trim();
    if (k === "alg" || k === "algorithm") cfg.alg = v;
    else if (k === "issuer" || k === "iss") cfg.issuer = v;
    else if (k === "audience" || k === "aud") cfg.audience = v;
    else if (k === "ttl" || k === "exp") cfg.ttl = v;
  }

  if (!ALLOWED_ALGS.has(cfg.alg)) {
    return {
      ok: false,
      error: "Unsupported or insecure JWT algorithm. Choose RS256, ES256, EdDSA, PS256, or HS256.",
    };
  }

  const ttlSec = ttlToSeconds(cfg.ttl);
  const signEnv = cfg.alg === "HS256" ? "JWT_HMAC_KEY" : "JWT_PRIVATE_KEY";
  const verifyEnv = cfg.alg === "HS256" ? "JWT_HMAC_KEY" : "JWT_PUBLIC_KEY";

  const js = `import jwt from "jsonwebtoken";

const ALG = ${JSON.stringify(cfg.alg)};
const ISSUER = ${JSON.stringify(cfg.issuer)};
const AUDIENCE = ${JSON.stringify(cfg.audience)};
const TTL = ${JSON.stringify(cfg.ttl)};

export function issueToken(claims) {
  const signingKey = process.env.${signEnv};
  if (!signingKey) throw new Error("Missing ${signEnv}");
  return jwt.sign(claims, signingKey, {
    algorithm: ALG,
    issuer: ISSUER,
    audience: AUDIENCE,
    expiresIn: TTL,
  });
}

export function verifyToken(token) {
  const verifyKey = process.env.${verifyEnv};
  if (!verifyKey) throw new Error("Missing ${verifyEnv}");
  return jwt.verify(token, verifyKey, {
    algorithms: [ALG],
    issuer: ISSUER,
    audience: AUDIENCE,
    clockTolerance: 5,
  });
}
`;

  const py = `import os
from datetime import datetime, timedelta, timezone
import jwt

ALG = ${JSON.stringify(cfg.alg)}
ISSUER = ${JSON.stringify(cfg.issuer)}
AUDIENCE = ${JSON.stringify(cfg.audience)}
TTL_SECONDS = ${ttlSec}


def issue_token(claims: dict) -> str:
    signing_key = os.environ[${JSON.stringify(signEnv)}]
    now = datetime.now(timezone.utc)
    payload = {**claims, "iss": ISSUER, "aud": AUDIENCE, "iat": now, "exp": now + timedelta(seconds=TTL_SECONDS)}
    return jwt.encode(payload, signing_key, algorithm=ALG)


def verify_token(token: str) -> dict:
    verify_key = os.environ[${JSON.stringify(verifyEnv)}]
    return jwt.decode(
        token,
        verify_key,
        algorithms=[ALG],
        issuer=ISSUER,
        audience=AUDIENCE,
        leeway=5,
        options={"require": ["exp", "iss", "aud"]},
    )
`;

  return {
    ok: true,
    config: cfg,
    js,
    py,
    code: `// ===== Node.js (jsonwebtoken) =====\n${js}\n# ===== Python (PyJWT) =====\n${py}`,
  };
}
