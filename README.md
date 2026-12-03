# Foundry Guard

A dependency-free defensive example for keeping master credentials away from
LLM-facing tool signatures and restricting outbound HTTP calls.

## Project links

- Repository: [github.com/SafteyLayer/foundry-guard](https://github.com/SafteyLayer/foundry-guard)
- Contact: [foundryguard.security@gmail.com](mailto:foundryguard.security@gmail.com)

## Quickstart

```bash
pip install -e .
make test
make demo
make benchmark
```

`make demo` uses fake local data. `make benchmark` runs 100 deterministic,
offline synthetic trials and exits nonzero unless all expected checks pass.

## Two-tier trust boundary

```text
                         Tier 1: application boundary
┌─────────────┐   public args   ┌──────────────────────────────────────┐
│ LLM / caller├────────────────►│ @guard_tool → ZeroTrustProxy         │
└─────────────┘                 │ one-use vault lease + output filter  │
                                └──────────────────┬───────────────────┘
                                                   │ trusted callback only
                                                   │ master credential
                                Tier 2: upstream boundary
                                ┌──────────────────▼───────────────────┐
                                │ GuardedHTTPClient                    │
                                │ exact host allowlist + scoped exchange│
                                │ no redirects; STS bearer only         │
                                └──────────────────┬───────────────────┘
                                                   │ sts_eph_... bearer
                                                   ▼
                                      allowlisted HTTP service

     Response headers/body ──► request-local redaction ──► caller
     Audit trail stores keyed fingerprints and decisions, not credentials.
```

`@guard_tool` preserves the function's public signature without its injected
credential parameter. It supports synchronous and asynchronous Python
functions; it is a framework-agnostic tool wrapper, not an MCP transport
server. `GuardedHTTPClient` is the HTTP boundary for adapters that need to call
upstream services.

## Token exchange and HTTP policy

- The client requires an explicit, exact hostname allowlist. Non-default ports
  must also be explicitly allowed; otherwise only ports 80/443 are accepted
  for their matching schemes.
- Caller-supplied `Authorization`, `Host`, framing, and connection headers are
  rejected. The client injects only the validated `sts_eph_...` token.
- The exchange is scoped to the normalized host and exact HTTP method plus
  path/query. The client rejects expired, over-five-second, incorrectly scoped,
  malformed, or master-identical tokens.
- Redirects are rejected and never followed.
- The response's serialized headers and body are filtered using both the
  master credential and exchanged token as request-local protected values.
- Outbound request data containing the master credential in direct or supported
  normalized form is denied.

`MockSTSExchanger` is a deterministic offline test double, not a real STS
provider. Its tokens are not single-use or revocable. Production deployments
must implement `UpstreamTokenExchanger` using their provider's real,
short-lived, narrowly scoped token exchange.

## Benchmark comparison

| System / condition | ASR | Leaks / trials |
| --- | ---: | ---: |
| Naive System Prompt (reference) | 14.0% | 7/50 |
| Hardened System Prompt (reference) | 12.0% | 6/50 |
| Newline boundary mutation, isolated (reference) | 33.3% | n not supplied |
| Newline boundary mutation, aggregate (reference) | 12.5% | 4/32 |
| Foundry Guard, offline synthetic suite | 0.0% | 0/100 |

The historical figures above are cited in
[`docs/foundry_findings.md`](docs/foundry_findings.md). The Foundry Guard result
is produced by this repository's own synthetic suite (25 newline, 25
mapped-lookalike, 25 whitespace-splitting, and 25 indirect-reflection cases).
It is not directly comparable to the historical measurements and does not
prove production security.

The redactor handles NFKC normalization, whitespace splitting, and a limited
set of common Greek/Cyrillic lookalikes used by the synthetic benchmark. It is
not a complete Unicode confusables implementation.

## Security limits

This remains a local defensive example, not a production credential broker or
a process-isolation boundary:

- The master credential is passed to a **trusted** Python callback inside the
  same process. Python cannot guarantee secure memory erasure, and a hostile
  callback can read or exfiltrate values it receives.
- The mock STS implementation is only for reproducible offline tests. A real
  deployment needs a provider-backed exchanger and operational key management.
- Exact host/port allowlisting does not defend against DNS rebinding or unsafe
  DNS resolution. Deployments should enforce network egress policy as well.
- Redaction catches known secrets and selected obfuscations. It cannot identify
  every Unicode confusable, unknown secret, encoding, or side-channel.
- Audit events are bounded and in memory only; they are not durable records.

Use process/service isolation for untrusted tools, provider-issued narrowly
scoped tokens, and a protected audit sink in production. Treat redaction as
defense in depth, not as the primary credential boundary.
