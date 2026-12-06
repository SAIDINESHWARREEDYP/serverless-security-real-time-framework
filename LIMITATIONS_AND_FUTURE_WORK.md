# PHASE 13 — Architectural Limitations & Future Research Directions

## 1. Identified Architectural Limitations

1. **In-Memory Cache vs. Distributed Cluster State**:
   - In horizontally autoscaled serverless container environments (e.g. 100+ concurrent worker instances), rate-limiting and temporary MFA challenge maps benefit from distributed Redis/KV caches to prevent cache divergence across distinct nodes.
2. **Regex-Based Payload Inspection Complexity**:
   - While regular expressions execute in $< 0.25\text{ ms}$, highly polymorphic adversarial payloads with nested multi-layer base64/hex encoding require recursive decoding pipelines to detect obfuscated payloads.
3. **Hardware Token (FIDO2 / WebAuthn) & External Provider Scope**:
   - Currently, factor 2 authentication implements laptop-accessible single-use SHA-256 recovery codes, optional RFC 6238 TOTP (Google/Microsoft Authenticator), and server-side Email OTP; direct SMS carrier dispatch is intentionally disabled (`501 Not Implemented`). Integrating hardware security keys (FIDO2 / WebAuthn) would raise hardware assurance.
4. **Remote Edge Deployment, Live OAuth Consent & Dependency Upgrades**:
   - Remote Cloudflare Workers/D1 execution, live Google OAuth 2.0 interactive consent (`0` credentials in sandbox D1), and major/minor upgrades for the 17 transitive/dev advisories flagged by `bun audit` remain operational deployment tasks outside the local sandbox.

---

## 2. Future Work & Enhancements

1. **Dynamic Markov Graph Auto-Discovery**:
   - Automatically infer valid function invocation sequence graphs from OpenAPI / AsyncAPI specifications or historical trace graphs using continuous Bayesian learning.
2. **Zero-Knowledge Proofs for Auditing**:
   - Enable external third-party compliance auditors to verify hash-chain validity and absence of tampering without exposing proprietary operational payload metadata.
3. **Distributed eBPF Kernel Tracing**:
   - Extend the serverless edge verification proxy with Linux eBPF probes for sub-microsecond system call interception in containerized serverless runtimes (AWS Firecracker / gVisor).
