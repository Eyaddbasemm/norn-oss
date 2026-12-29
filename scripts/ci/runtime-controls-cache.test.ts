import { describe, test } from "bun:test"
import assert from "node:assert/strict"
import { chmodSync, mkdirSync, readFileSync, writeFileSync } from "node:fs"
import { join } from "node:path"
import { Arbitrary, Effect, checkProperty, literals } from "../../tools/norn-ts/test/property.ts"
import {
  ScriptError,
  type EnvMap,
  repoRootFromScript,
  runCapture,
  withTempDir,
} from "./lib/runtime.ts"
import {
  RUNTIME_CONTROLS_MODES,
  RUNTIME_CONTROLS_NAMESPACE,
  buildColdControlsEnv,
  formatMbxSessionReport,
  parseRuntimeControlsArgs,
  prepareRuntimeControlsEnv,
  readRuntimeControlsMbxSessions,
  runRuntimeControlsWithMbx,
} from "./runtime-controls-mbx.ts"

const REPO = repoRootFromScript(import.meta.dir, 2)
const PINNED_SETUP_BUN = "oven-sh/setup-bun@0c5077e51419868618aeaa5fe8019c62421857d6"

const RUNTIME_CONTROL_JOBS = [
  { job: "runtime_controls", mode: "--runtime" },
  { job: "evolution_engine_runtime_controls", mode: "--evolution-engine-runtime" },
  { job: "evolution_cli_runtime_controls", mode: "--evolution-cli-runtime" },
] as const

const COLD_ONLY_PROOF_JOBS = ["verus", "spock", "assurance"] as const

interface WorkflowStep {
  readonly id?: string
  readonly name?: string
  readonly uses?: string
  readonly if?: string
  readonly run?: string
  readonly env?: Readonly<Record<string, unknown>>
}

interface WorkflowJob {
  readonly permissions?: Readonly<Record<string, unknown>>
  readonly env?: Readonly<Record<string, unknown>>
  readonly steps?: readonly WorkflowStep[]
}

interface WorkflowDoc {
  readonly jobs?: Readonly<Record<string, WorkflowJob>>
}

interface ActionsContext {
  readonly eventName: string
  readonly headRepo: string
  readonly repository: string
}

function parseCiWorkflow(): WorkflowDoc {
  return Bun.YAML.parse(readFileSync(join(REPO, ".github/workflows/ci.yml"), "utf8")) as WorkflowDoc
}

function evaluateActionsExpr(rawExpr: string, ctx: ActionsContext): unknown {
  const trimmed = rawExpr.trim()
  const inner = trimmed.startsWith("${{") && trimmed.endsWith("}}") ? trimmed.slice(3, -2).trim() : trimmed

  const resolveAtom = (token: string): unknown => {
    const t = token.trim()
    if (t.startsWith("'") && t.endsWith("'")) return t.slice(1, -1)
    if (t === "true") return true
    if (t === "false") return false
    if (t === "github.event_name") return ctx.eventName
    if (t === "github.event.pull_request.head.repo.full_name") return ctx.headRepo
    if (t === "github.repository") return ctx.repository
    throw new Error(`unsupported expression atom: ${t}`)
  }

  const evalCmp = (part: string): unknown => {
    const eq = part.indexOf("==")
    const neq = part.indexOf("!=")
    if (eq !== -1 && (neq === -1 || eq < neq)) {
      return resolveAtom(part.slice(0, eq)) === resolveAtom(part.slice(eq + 2))
    }
    if (neq !== -1) {
      return resolveAtom(part.slice(0, neq)) !== resolveAtom(part.slice(neq + 2))
    }
    return resolveAtom(part)
  }

  const evalAnd = (part: string): unknown => {
    const terms = part.split("&&")
    let last: unknown = true
    for (const term of terms) {
      last = evalCmp(term)
      if (!last) return last
    }
    return last
  }

  const branches = inner.split("||")
  let last: unknown = false
  for (const branch of branches) {
    last = evalAnd(branch)
    if (last) return last
  }
  return last
}

function allEventContexts(): readonly ActionsContext[] {
  const events = ["pull_request", "push", "merge_group", "workflow_dispatch", "schedule"] as const
  const repos = ["Norn-cloud/norn-oss", "external-user/norn-oss", ""] as const
  const out: ActionsContext[] = []
  for (const eventName of events) {
    for (const headRepo of repos) {
      out.push({ eventName, headRepo, repository: "Norn-cloud/norn-oss" })
    }
  }
  return out
}

function assertMatchesSameRepoPrOnly(expr: string, expectString: boolean): void {
  for (const ctx of allEventContexts()) {
    const want = ctx.eventName === "pull_request" && ctx.headRepo === ctx.repository
    const got = evaluateActionsExpr(expr, ctx)
    assert.equal(got, expectString ? (want ? "true" : "false") : want, `${expr} @ ${JSON.stringify(ctx)}`)
  }
}

describe("runtime_controls read-only mbx workflow policy and fallback", () => {
  test("real ci.yml expressions gate all three runtime control jobs strictly to same-repo PRs and reject mutated expressions", () => {
    const doc = parseCiWorkflow()
    return Effect.runPromise(
      checkProperty(
        "every runtime control job delegates to runtime-controls-mbx.ts only on same-repo PRs",
        RUNTIME_CONTROL_JOBS,
        ({ job: jobName, mode }) =>
          Effect.sync(() => {
            const job = doc.jobs?.[jobName]
            assert(job, `missing job ${jobName}`)
            assert.deepEqual(job.permissions, { contents: "read", "id-token": "write" })
            assert.equal(job.env?.CARGO_INCREMENTAL, "1")

            const steps = job.steps ?? []
            const setupBun = steps.find(s => s.uses === PINNED_SETUP_BUN)
            assert(setupBun?.if, `${jobName}: missing pinned setup-bun`)
            assertMatchesSameRepoPrOnly(setupBun.if, false)

            const installDeps = steps.find(s => s.name === "Install Effect runtime dependencies for CI scripts")
            assert(installDeps?.if, `${jobName}: missing Effect deps install step`)
            assertMatchesSameRepoPrOnly(installDeps.if, false)
            assert(installDeps.run?.includes("bun install --frozen-lockfile --ignore-scripts"))

            const oidcStep = steps.find(s => s.id === "cache-creds")
            assert(oidcStep?.if, `${jobName}: missing OIDC cache credentials step`)
            assertMatchesSameRepoPrOnly(oidcStep.if, false)
            assert.equal(oidcStep.env?.OIDC_IDENTITY_ID, "${{ vars.NORN_CACHE_READER_IDENTITY_ID }}")
            assert.equal(oidcStep.env?.OIDC_PROJECT_ID, "${{ vars.NORN_CACHE_READER_PROJECT_ID }}")
            assert(oidcStep.run?.includes("bun scripts/ci/oidc-secrets.ts --optional prod /sccache"))
            assert(!JSON.stringify(job).includes("NORN_CACHE_WRITER_"))

            const runStep = steps.find(s => s.run?.includes("verification/engine/controls.py"))
            assert(runStep, `${jobName}: missing controls.py execution step`)
            assert(typeof runStep.env?.NORN_MBX_ENABLE === "string")
            assertMatchesSameRepoPrOnly(runStep.env.NORN_MBX_ENABLE, true)
            assert.equal(runStep.env?.MBX_REMOTE_MODE, "read-only")
            assert.equal(runStep.env?.MBX_REMOTE_TRUST_WRITES, "false")
            assert.equal(runStep.env?.NORN_MBX_BUCKET, "${{ steps.cache-creds.outputs.norn_sccache_bucket }}")
            assert.equal(runStep.env?.NORN_MBX_ENDPOINT, "${{ steps.cache-creds.outputs.norn_sccache_endpoint }}")
            assert.equal(runStep.env?.AWS_ACCESS_KEY_ID, "${{ steps.cache-creds.outputs.norn_sccache_key_id }}")
            assert.equal(runStep.env?.AWS_SECRET_ACCESS_KEY, "${{ steps.cache-creds.outputs.norn_sccache_secret }}")
            assert(runStep.run?.includes(`bun scripts/ci/runtime-controls-mbx.ts --mode ${mode}`))
            assert(runStep.run?.includes(`python3 -B verification/engine/controls.py ${mode}`))
            assert(!runStep.run?.includes("GITHUB_ENV"))
            assert(!runStep.run?.includes("MBX_REMOTE_URL"))

            for (const step of steps) {
              assert(!step.uses?.startsWith("actions/cache/save@"), `${jobName}: must never save caches`)
            }

            const mutatedIfs = [
              setupBun.if.replace("==", "!="),
              setupBun.if.replace("github.event_name == 'pull_request' && ", ""),
              setupBun.if.replace(" && github.event.pull_request.head.repo.full_name == github.repository", ""),
            ]
            for (const broken of mutatedIfs) {
              assert.throws(() => assertMatchesSameRepoPrOnly(broken, false))
            }
            const mutatedEnables = [
              runStep.env.NORN_MBX_ENABLE.replace("==", "!="),
              runStep.env.NORN_MBX_ENABLE.replace("'true' || 'false'", "'false' || 'true'"),
            ]
            for (const broken of mutatedEnables) {
              assert.throws(() => assertMatchesSameRepoPrOnly(broken, true))
            }
          }),
      ),
    )
  })

  test("formal proof and assurance jobs remain free of OIDC and remote compiler cache steps", () => {
    const doc = parseCiWorkflow()
    return Effect.runPromise(
      checkProperty(
        "verus, spock, and assurance never request id-token or oidc-secrets",
        COLD_ONLY_PROOF_JOBS,
        jobName =>
          Effect.sync(() => {
            const job = doc.jobs?.[jobName]
            assert(job, `missing job ${jobName}`)
            assert.equal(job.permissions?.["id-token"], undefined)
            const serialized = JSON.stringify(job)
            assert(!serialized.includes("oidc-secrets.ts"))
            assert(!serialized.includes("install-mbx.ts"))
            assert(!serialized.includes("runtime-controls-mbx.ts"))
            assert(!serialized.includes("MBX_REMOTE_"))
          }),
      ),
    )
  })

  test("failed mbx install or setup falls back to a clean cold environment and active runs emit hit summaries", () => {
    const scenarios = [
      "disabled",
      "missing-creds",
      "install-fails",
      "setup-fails",
      "missing-shim",
      "active",
    ] as const
    const pairs = scenarios.flatMap(scenario =>
      RUNTIME_CONTROLS_MODES.map(mode => ({ scenario, mode })),
    )

    return Effect.runPromise(
      checkProperty(
        "every failure mode strips all mbx state and runs cold; active mode enables read-only mbx and reports hits",
        pairs,
        ({ scenario, mode }) =>
          withTempDir("rc-mbx-law-", root =>
            Effect.gen(function* () {
              const baseEnv: EnvMap = {
                PATH: process.env.PATH ?? "/usr/bin",
                HOME: root,
                NORN_MBX_ENABLE: scenario === "disabled" ? "false" : "true",
                ...(scenario === "missing-creds"
                  ? {}
                  : {
                      NORN_MBX_BUCKET: "test-bucket",
                      NORN_MBX_ENDPOINT: "https://cache.example.test",
                      AWS_ACCESS_KEY_ID: "reader-key",
                      AWS_SECRET_ACCESS_KEY: "reader-secret",
                    }),
                MBX_REMOTE_MODE: "read-only",
                MBX_REMOTE_TRUST_WRITES: "false",
                CARGO_INCREMENTAL: "1",
              }

              const deps = {
                install: (dest: string) =>
                  Effect.gen(function* () {
                    if (scenario === "install-fails") {
                      return yield* Effect.fail(new ScriptError({ message: "simulated install failure", exitCode: 1 }))
                    }
                    mkdirSync(dest, { recursive: true })
                    const bin = join(dest, "mbx")
                    writeFileSync(bin, "#!/bin/sh\nexit 0\n")
                    chmodSync(bin, 0o755)
                    return 0
                  }),
                runSetup: (_bin: string, _cwd: string, env: EnvMap) =>
                  Effect.sync(() => {
                    if (scenario === "setup-fails") {
                      return { exitCode: 1, stderr: "simulated setup failure" }
                    }
                    if (scenario === "active") {
                      const shimDir = join(env.XDG_DATA_HOME!, "mbx", "bin")
                      mkdirSync(shimDir, { recursive: true })
                      const cargo = join(shimDir, "cargo")
                      writeFileSync(cargo, "#!/bin/sh\nexit 0\n")
                      chmodSync(cargo, 0o755)
                    }
                    return { exitCode: 0, stderr: "" }
                  }),
              }

              const scratch = join(root, "scratch")
              mkdirSync(scratch, { recursive: true })
              const prepared = yield* prepareRuntimeControlsEnv(baseEnv, root, scratch, deps)

              if (scenario === "active") {
                assert.equal(prepared.mbxActive, true)
                assert.equal(prepared.env.MBX_REMOTE_URL, "s3://test-bucket/mbx-oss")
                assert.equal(prepared.env.MBX_REMOTE_NAMESPACE, RUNTIME_CONTROLS_NAMESPACE)
                assert.equal(prepared.env.MBX_REMOTE_MODE, "read-only")
                assert.equal(prepared.env.MBX_REMOTE_TRUST_WRITES, "false")
                assert.equal(prepared.env.CARGO_INCREMENTAL, "0")
                assert.equal(prepared.env.CARGO_PROFILE_TEST_LTO, "off")
                assert(prepared.reportsDir)
                assert.equal(prepared.env.NORN_CI_MBX_REPORTS, prepared.reportsDir)

                writeFileSync(
                  join(prepared.reportsDir, "evolution-clean-pack-lock.1.json"),
                  JSON.stringify({
                    version: 6,
                    session_duration_ns: 2_500_000_000,
                    hits: 512,
                    misses: 4,
                    unconsulted: 0,
                    prefetched_actions: 600,
                    downloaded_bytes: 104_857_600,
                    uploaded_bytes: 0,
                    predictions_loaded: 1,
                    remote_manifest_lookups: 1,
                    remote_failures: 0,
                    remote_skipped: 0,
                    bypasses: { "compiler-query": 3 },
                  }),
                )
                const sessions = readRuntimeControlsMbxSessions(prepared.reportsDir)
                assert.equal(sessions.length, 1)
                assert.equal(sessions[0]!.hits, 512)
                assert.equal(sessions[0]!.bypasses, 0)
                const formatted = formatMbxSessionReport(mode, sessions)
                assert(formatted.logLines[0]!.includes("hits=512 misses=4"))
                assert(formatted.summaryMarkdown.includes("evolution-clean-pack-lock"))
              } else {
                assert.equal(prepared.mbxActive, false)
                assert.equal(prepared.reportsDir, undefined)
                assert.equal(prepared.env.CARGO_INCREMENTAL, "1")
                assert.equal(prepared.env.CARGO, undefined)
                assert.equal(prepared.env.CARGO_PROFILE_TEST_LTO, undefined)
                assert.equal(prepared.env.NORN_CI_MBX_REPORTS, undefined)
                for (const key of Object.keys(prepared.env)) {
                  assert(!key.startsWith("MBX_"), `leaked ${key} on ${scenario}`)
                  assert(!key.startsWith("NORN_MBX_"), `leaked ${key} on ${scenario}`)
                  assert(!key.startsWith("AWS_"), `leaked ${key} on ${scenario}`)
                }
                assert(!(prepared.env.PATH ?? "").includes(scratch))
                assert.equal(Boolean(prepared.warning), scenario !== "disabled")
              }

              const outPath = join(root, "out.json")
              const code = yield* runRuntimeControlsWithMbx(
                ["--mode", mode, "--output", outPath],
                {
                  cwd: root,
                  env: baseEnv,
                  deps,
                  controlsCommand: m => [
                    "python3",
                    "-c",
                    `import json, os, sys; print(json.dumps({"mode": sys.argv[1], "inc": os.environ.get("CARGO_INCREMENTAL"), "mbx": os.environ.get("MBX_REMOTE_URL")}))`,
                    m,
                  ],
                },
              )
              assert.equal(code, 0)
              const observed = JSON.parse(readFileSync(outPath, "utf8")) as {
                readonly mode: string
                readonly inc: string
                readonly mbx: string | null
              }
              assert.equal(observed.mode, mode)
              assert.equal(observed.inc, scenario === "active" ? "0" : "1")
              assert.equal(observed.mbx, scenario === "active" ? "s3://test-bucket/mbx-oss" : null)
            }),
          ),
      ),
    )
  })

  test("buildColdControlsEnv strips every cache and AWS variable across generated environments", () =>
    Effect.runPromise(
      checkProperty(
        "cold environment never retains MBX_, NORN_MBX_, AWS_, CARGO, CARGO_PROFILE_TEST_LTO, or RUSTC_WRAPPER",
        Arbitrary.all({
          inc: literals(["unset", "", "0", "1"]),
          hasMbx: literals([true, false]),
          hasAws: literals([true, false]),
          hasWrapper: literals([true, false]),
          hasCargo: literals([true, false]),
          mode: literals(["--runtime", "--evolution-engine-runtime", "--evolution-cli-runtime", "--formal", "--bad"]),
        }),
        ({ inc, hasMbx, hasAws, hasWrapper, hasCargo, mode }) =>
          Effect.gen(function* () {
            const env: EnvMap = {
              PATH: "/tmp/shim:/usr/bin:/tmp/mbx-bin",
              KEEP_ME: "yes",
              ...(inc !== "unset" ? { CARGO_INCREMENTAL: inc } : {}),
              ...(hasMbx ? { MBX_REMOTE_URL: "s3://b/p", MBX_REMOTE_MODE: "read-only", NORN_MBX_ENABLE: "true", NORN_CI_MBX_REPORTS: "/tmp/r" } : {}),
              ...(hasAws ? { AWS_ACCESS_KEY_ID: "k", AWS_SECRET_ACCESS_KEY: "s" } : {}),
              ...(hasWrapper ? { RUSTC_WRAPPER: "/usr/bin/wrapper" } : {}),
              ...(hasCargo ? { CARGO: "/tmp/shim/cargo", CARGO_PROFILE_TEST_LTO: "off" } : {}),
            }
            const cold = buildColdControlsEnv(env, ["/tmp/shim", "/tmp/mbx-bin"])
            assert.equal(cold.CARGO_INCREMENTAL, "1")
            assert.equal(cold.KEEP_ME, "yes")
            assert.equal(cold.PATH, "/usr/bin")
            assert.equal(cold.CARGO, undefined)
            assert.equal(cold.CARGO_PROFILE_TEST_LTO, undefined)
            assert.equal(cold.RUSTC_WRAPPER, undefined)
            assert.equal(cold.NORN_CI_MBX_REPORTS, undefined)
            for (const key of Object.keys(cold)) {
              assert(!key.startsWith("MBX_"))
              assert(!key.startsWith("NORN_MBX_"))
              assert(!key.startsWith("AWS_"))
            }
            const parsed = yield* Effect.result(parseRuntimeControlsArgs(["--mode", mode, "--output", "/tmp/out.json"]))
            const validMode = (RUNTIME_CONTROLS_MODES as readonly string[]).includes(mode)
            assert.equal(parsed._tag === "Success", validMode)
          }),
        { seed: 0x50110002, runs: 80 },
      ),
    ))

  test("CLI entrypoint rejects invalid modes when invoked as a standalone subprocess", () =>
    Effect.runPromise(
      checkProperty(
        "standalone CLI invocation executes and exits 2 on invalid arguments",
        [
          [],
          ["--mode", "--formal", "--output", "/tmp/out.json"],
          ["--mode", "--runtime"],
          ["--unknown"],
        ] as const,
        args =>
          Effect.gen(function* () {
            const res = yield* runCapture(["bun", "scripts/ci/runtime-controls-mbx.ts", ...args], { cwd: REPO })
            assert.equal(res.exitCode, 2)
          }),
      ),
    ))
})
