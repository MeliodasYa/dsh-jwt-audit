# dsh-jwt-audit

Zero-token JWT misuse auditor for JS/TS and Python: flags jwt.decode() used without verification, verify_signature=False, alg 'none' and missing algorithms allowlists (algorithm confusion), hardcoded signing secrets, tokens issued without expiry, ignoreExpiration, and tokens stored in localStorage, plus a hardened sign/verify generator.

Built for **DeepSeek Harness (`dsh`)**: zero npm dependencies, zero LLM tokens, owner-only API routes.

## Agent tools

- `jwt_audit_scan`: Scan JS/TS and Python files for JWT misuse: unverified jwt.decode(), verify_signature=False, alg none, missing algorithms allowlists, hardcoded secrets, tokens without expiry, ignoreExpiration, and localStorage token storage.
- `jwt_audit_generate_helpers`: Generate hardened JWT issue/verify helpers for jsonwebtoken (Node.js) and PyJWT from 'alg=RS256 issuer=... audience=... ttl=15m'.

## Develop

```bash
npm run check
```

## License

MIT
