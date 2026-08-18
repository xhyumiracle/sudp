/**
 * SUDP protocol microbenchmark.
 *
 * Drives the same code path as runner.ts (Phases I, II.1, II.2, II.3+III.1)
 * in a timed loop against the demo custodian, plus a baseline: a direct
 * bearer-authenticated call over the same HTTP stack with no protocol
 * involvement. Reports per-phase latency (mean/std/p50/p95 over N
 * iterations after warmup) and request sizes.
 *
 * Run via ../bench.sh, or directly: npx tsx bench.ts
 */

import { spawn, type ChildProcess } from "node:child_process";
import { setTimeout as sleep } from "node:timers/promises";
import { performance } from "node:perf_hooks";

import { computeBinding, DS_BIND } from "@sudp-protocol/authorizer";
import { useOp, type Operation } from "@sudp-protocol/requester";

const AUTH_SECRET = new TextEncoder().encode("would-be-WebAuthn-PRF-output");
const CREDENTIAL_ID = new TextEncoder().encode("demo-cred");
const WRAPPING_KEY = new Uint8Array(32).fill(0xaa);
const PRF_SALT = new Uint8Array(32).fill(0xbb);

const BASE_URL = process.env["SUDP_DEMO_URL"] ?? "http://127.0.0.1:28790";
const CUSTODIAN_BIN =
  process.env["SUDP_DEMO_BIN"] ??
  "../custodian/target/release/sudp-demo-custodian";
const N = Number(process.env["BENCH_N"] ?? 100);
const WARMUP = Number(process.env["BENCH_WARMUP"] ?? 10);

function b64(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString("base64");
}
function fromB64(s: string): Uint8Array {
  return new Uint8Array(Buffer.from(s, "base64"));
}

async function call<T>(
  method: string,
  path: string,
  body?: unknown,
  bearer = false,
): Promise<{ data: T; reqBytes: number }> {
  const payload = body !== undefined ? JSON.stringify(body) : undefined;
  const headers: Record<string, string> = { "content-type": "application/json" };
  if (bearer) headers["authorization"] = "Bearer sk_live_top_secret";
  const r = await fetch(`${BASE_URL}${path}`, { method, headers, body: payload });
  const text = await r.text();
  if (!r.ok) throw new Error(`HTTP ${r.status} ${method} ${path}: ${text}`);
  return {
    data: JSON.parse(text) as T,
    reqBytes: payload ? Buffer.byteLength(payload) : 0,
  };
}

async function waitForReady(): Promise<void> {
  for (let i = 0; i < 100; i++) {
    try {
      await call<{ status: string }>("GET", "/health");
      return;
    } catch {
      await sleep(100);
    }
  }
  throw new Error("custodian did not become ready");
}

async function mockSign(secret: Uint8Array, beta: Uint8Array): Promise<Uint8Array> {
  const buf = new Uint8Array(secret.byteLength + beta.byteLength);
  buf.set(secret, 0);
  buf.set(beta, secret.byteLength);
  const digest = await crypto.subtle.digest("SHA-256", buf as unknown as ArrayBuffer);
  return new Uint8Array(digest);
}

function stats(xs: number[]): { mean: number; std: number; p50: number; p95: number } {
  const s = [...xs].sort((a, b) => a - b);
  const mean = xs.reduce((a, b) => a + b, 0) / xs.length;
  const std = Math.sqrt(xs.reduce((a, b) => a + (b - mean) ** 2, 0) / xs.length);
  const q = (p: number) => s[Math.min(s.length - 1, Math.floor(p * s.length))];
  return { mean, std, p50: q(0.5), p95: q(0.95) };
}

function row(name: string, xs: number[]): string {
  const t = stats(xs);
  return `${name.padEnd(28)} ${t.mean.toFixed(2).padStart(8)} ${t.std
    .toFixed(2)
    .padStart(8)} ${t.p50.toFixed(2).padStart(8)} ${t.p95.toFixed(2).padStart(8)}`;
}

let child: ChildProcess | undefined;

async function main(): Promise<void> {
  child = spawn(CUSTODIAN_BIN, [], {
    stdio: ["ignore", "ignore", "ignore"],
    env: { ...process.env, SUDP_DEMO_BIND: BASE_URL.replace("http://", "") },
  });
  child.on("error", (err) => {
    console.error(`failed to spawn ${CUSTODIAN_BIN}: ${err.message}`);
    process.exit(2);
  });
  await waitForReady();

  const setup = await call<{ sealed_state_id: string }>("POST", "/sudp/v1/setup", {
    credential_id_b64: b64(CREDENTIAL_ID),
    secret_b64: b64(AUTH_SECRET),
    prf_salt_b64: b64(PRF_SALT),
    wrapping_key_b64: b64(WRAPPING_KEY),
    initial_secrets: {
      "env.api_key": b64(new TextEncoder().encode("sk_live_top_secret")),
    },
  });
  const sid = setup.data.sealed_state_id;

  const t_issue: number[] = [];
  const t_sign: number[] = [];
  const t_redeem: number[] = [];
  const t_e2e: number[] = [];
  let grantBytes = 0;

  async function cycle(record: boolean): Promise<void> {
    const op: Operation = useOp({
      target: "env.api_key",
      redeemer: "demo-custodian",
      scope: { endpoint: "GET /repos/me" },
      iat: Math.floor(Date.now() / 1000),
      exp: Math.floor(Date.now() / 1000) + 600,
    });
    const a = performance.now();
    const proposal = await call<{ request_id: string; r_b64: string }>(
      "POST",
      "/sudp/v1/use",
      { sealed_state_id: sid, op },
    );
    const b = performance.now();
    const rBytes = fromB64(proposal.data.r_b64);
    const beta = await computeBinding(DS_BIND, rBytes, op);
    const tag = await mockSign(AUTH_SECRET, beta);
    const c = performance.now();
    const redeem = await call<{ status: number }>(
      "POST",
      `/sudp/v1/use/${proposal.data.request_id}/redeem`,
      {
        sealed_state_id: sid,
        op,
        credential_id_b64: b64(CREDENTIAL_ID),
        wrapping_key_b64: b64(WRAPPING_KEY),
        assertion: { credential_id: Array.from(CREDENTIAL_ID), tag: Array.from(tag) },
      },
    );
    const d = performance.now();
    if (record) {
      t_issue.push(b - a);
      t_sign.push(c - b);
      t_redeem.push(d - c);
      t_e2e.push(d - a);
      grantBytes = redeem.reqBytes;
    }
  }

  for (let i = 0; i < WARMUP; i++) await cycle(false);
  for (let i = 0; i < N; i++) await cycle(true);

  const t_base: number[] = [];
  let baseBytes = 0;
  const basePayload = { endpoint: "GET /repos/me" };
  for (let i = 0; i < WARMUP; i++) await call("POST", "/baseline/echo", basePayload, true);
  for (let i = 0; i < N; i++) {
    const a = performance.now();
    const r = await call("POST", "/baseline/echo", basePayload, true);
    t_base.push(performance.now() - a);
    baseBytes = r.reqBytes;
  }

  console.log(`SUDP microbenchmark  (N=${N}, warmup=${WARMUP}, loopback HTTP)`);
  console.log(`${"".padEnd(28)} ${"mean".padStart(8)} ${"std".padStart(8)} ${"p50".padStart(8)} ${"p95".padStart(8)}  [ms]`);
  console.log(row("baseline direct bearer call", t_base));
  console.log(row("II.1 proposal + freshness", t_issue));
  console.log(row("II.2 bind + sign (client)", t_sign));
  console.log(row("II.3+III.1 redeem + use", t_redeem));
  console.log(row("end-to-end mediated call", t_e2e));
  console.log(`grant request size: ${grantBytes} B; baseline request size: ${baseBytes} B (+${grantBytes - baseBytes} B)`);
  console.log(
    JSON.stringify(
      {
        n: N,
        baseline_ms: stats(t_base),
        phase2_issue_ms: stats(t_issue),
        phase2_sign_ms: stats(t_sign),
        phase23_redeem_ms: stats(t_redeem),
        e2e_ms: stats(t_e2e),
        grant_bytes: grantBytes,
        baseline_bytes: baseBytes,
      },
      null,
      0,
    ),
  );
}

process.on("SIGINT", () => {
  child?.kill();
  process.exit(130);
});

main()
  .then(() => child?.kill())
  .catch((e) => {
    console.error("bench failed:", e);
    child?.kill();
    process.exit(1);
  });
