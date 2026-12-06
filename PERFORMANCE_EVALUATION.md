# PHASE 12 — Performance & Overhead Evaluation

## 1. Reproducible Benchmarking Methodology

All latency and throughput measurements are generated directly by `scripts/benchmark.ts` (`npm run benchmark`), which isolates execution in an ephemeral SQLite WAL file via `SECURITY_DB_PATH` inside `/tmp` so persistent `server/data/security_framework.sqlite` records remain completely untouched.

### Benchmark Environment
- **Runtime:** Node.js `v22.23.5` (`tsx` + `node:sqlite` WAL mode)
- **Host / Kernel:** `linux/x64` (`4.19.0-gvisor`, 2 vCPU cores)
- **Execution Mode:** Sequential synchronous local loopback HTTP requests (1 client worker, HTTP Keep-Alive `fetch`)

### Scope Distinction (Isolated vs. End-to-End HTTP)
1. **Isolated 15-Step Pipeline** ($W = 25$ warmup, $N = 200$ invocations): In-process timing of `verificationService.execute15StepPipeline()`, including syntactic checks, RBAC matrix matching, Markov `function_rules` validation, 6-vector payload threat scanning, risk computation, and SHA-256 hash-chained `audit_events` WAL commit.
2. **HTTP Gateway ALLOW / SSRF BLOCK — Server-Timing Header** ($W = 5$ warmup, $N = 50$): Measures Express request-handler verification overhead (`X-Verification-Latency-MS`) after Express auth middleware.
3. **HTTP End-to-End Round-Trip ALLOW / SSRF BLOCK — Client->Server** ($W = 5$ warmup, $N = 50$): Measures complete client-to-server TCP loopback HTTP round-trip, JSON parsing, HS256 JWT validation, SQLite active session lookup, 15-step pipeline, SQLite WAL SHA-256 commit + HMAC anchor update (`335` audit records sealed), and response serialization.

---

## 2. Empirical Benchmark Results (`npm run benchmark` — `2026-12-05T06:34:45.790Z`)

| Benchmark Mode | Warmup ($W$) | Iterations ($N$) | Min (ms) | Mean (ms) | p50 (ms) | p95 (ms) | p99 (ms) | Max (ms) | Error Rate | Throughput (req/s) |
|---|---|---|---|---|---|---|---|---|---|---|
| **Isolated 15-Step Pipeline** (`execute15StepPipeline`) | 25 | 200 | **1.269** | **1.829** | **1.600** | **2.666** | **5.450** | **6.189** | **0% (0/200)** | **545.1** |
| **HTTP Gateway ALLOW (Server-Timing)** | 5 | 50 | **1.239** | **1.868** | **1.590** | **3.137** | **4.227** | **5.581** | **0% (0/50)** | **157.0** |
| **HTTP End-to-End ALLOW (Client->Server)** | 5 | 50 | **3.729** | **6.110** | **4.992** | **8.939** | **16.266** | **33.602** | **0% (0/50)** | **157.0** |
| **HTTP Gateway SSRF BLOCK (Server-Timing, `403`)** | 5 | 50 | **1.186** | **1.792** | **1.339** | **3.732** | **5.053** | **10.087** | **0% (0/50)** | **191.8** |
| **HTTP End-to-End SSRF BLOCK (Client->Server, `403`)** | 5 | 50 | **3.696** | **5.044** | **4.221** | **8.606** | **13.394** | **14.380** | **0% (0/50)** | **191.8** |

- **Total Audit Records Sealed with SHA-256 Chain + HMAC Anchor:** `335` (`0` unexpected errors across all 300 measured runs; production SQLite file untouched).

---

## 3. Architectural Comparison (Local Node/SQLite vs. Published *BAMBDA* Overhead)

| Verification Architecture | Execution Model | Measured / Published Metric | Fail-Closed Behavior |
|---|---|---|---|
| **BAMBDA** (Shin et al., *IEEE Access* 2025) [1] | Asynchronous / log-group temporal assertion with Lambda instrumentation | **8.12% relative warm-start execution overhead** (published) | Post-invocation / runtime monitor |
| **Proposed Framework — Isolated Pipeline** (`npm run benchmark`) | Synchronous in-line 15-step gateway verification (`node:sqlite` WAL) | **1.600 ms p50** / **1.829 ms mean** (**545.1 req/s**) | **Guaranteed Fail-Closed (`DENY` on fault)** |
| **Proposed Framework — Full HTTP Gateway (`ALLOW` / `SSRF BLOCK`)** | Full Express middleware + JWT + SQLite WAL audit hash chain | **1.590 ms / 1.339 ms p50 header** (**4.992 ms / 4.221 ms p50 RTT**) | **Guaranteed Fail-Closed (`401`/`403`/`503`)** |

> **Methodology & Comparability Note:** Because the *BAMBDA* base paper's AWS Lambda runtime environment, instrumented workloads, and CloudWatch log-group dataset are external and not reproducible here, **a direct empirical performance comparison or speedup claim against *BAMBDA* is not established**. All local benchmarks above strictly reflect single-node Node.js `v22.23.5` + isolated `/tmp` `node:sqlite` WAL execution (`SECURITY_DB_PATH`). Distributed Cloudflare Workers + remote Cloudflare D1 POP latencies across geographic regions remain **Pending** external deployment (`wrangler` CLI credentials are absent in this offline environment).
