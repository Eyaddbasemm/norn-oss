import { describe, test } from "bun:test"
import assert from "node:assert/strict"
import { chmodSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { Effect } from "./lib/runtime.ts"
import { VERUS_VERSION } from "./local-fast-loop.ts"
import {
  CARGO_COMPILE_FAILED_CODE,
  CARGO_MUTANTS_VERSION,
  DEFAULT_BUILD_TIMEOUT_SECONDS,
  DEFAULT_REPORT_PUBLIC_KEY_REL,
  ENCRYPTED_REPORT_ALG,
  ENCRYPTED_REPORT_FORMAT,
  EQUIVALENT_MUTANTS,
  LET_CHAIN_OR_ERROR_MESSAGE,
  LET_CHAIN_OR_SYNTHETIC_CODE,
  MIN_RSA_MODULUS_BITS,
  MUTANT_SHARDS,
  MUTANT_TARGETS,
  NEXTEST_MUTANTS_CONFIG_REL,
  NEXTEST_MUTANTS_PROFILE,
  NEXTEST_MUTANT_SHARDS,
  NEXTEST_TEST_RUN_FAILED_CODE,
  NIGHTLY_ROTATION_ANCHOR_MS,
  PRIVATE_REPORT_FILENAME,
  PUBLIC_MANIFEST_SCHEMA_VERSION,
  REPO,
  REPO_REPORT_PUBLIC_KEY_FINGERPRINT,
  ROTATED_TARGET_ID,
  SHARDING_STRATEGY,
  VERUS_MUTANT_SHARDS,
  WRITE_ROTATION_BUCKETS,
  type EncryptedReportEnvelope,
  type MutantJsonEntry,
  type PrivateReportMetadata,
  type PrivateShardReport,
  type PublicShardManifest,
  type PublicSliceErrorCode,
  type RunCoverageManifest,
  type SliceManifest,
  type VerusLineBounds,
  applySpanReplacement,
  buildBaselineBuildArgs,
  buildBaselineTestArgs,
  buildListMutantsArgs,
  buildRawFileListArgs,
  buildRunMutantsArgs,
  buildVerusEquivalenceSource,
  checkVerusPostconditionRejection,
  classifyOutcomes,
  computeBucketCoverageStatuses,
  computeCanonicalVerusBounds,
  decryptPrivateReport,
  deriveTestTimeoutSeconds,
  encryptPrivateReport,
  epochDayToIsoDate,
  evaluateRequiredCaught,
  extractCompletedBuckets,
  extractRustCompileDiagnostics,
  extractVerusRejectionExcerpt,
  filterTargetMutants,
  loadPriorManifests,
  parseMutantLocation,
  parseOutcomesJson,
  parsePriorManifest,
  parseSpkiPublicKeyPem,
  parseVerusSummaries,
  parseVerusVersion,
  parseWriteBucketMode,
  partitionIndicesIntoBuckets,
  planMutantsMatrix,
  renderCoverageMarkdown,
  rotationDayUtc,
  runCaptureExact,
  sanitizeCargoMutantsEnv,
  sanitizeMutantsEnv,
  selectShardIds,
  selectWriteRotationBucket,
  sha256Hex,
  targetById,
  toPublicSliceManifest,
  uniqueMutatedFiles,
  validateEncryptedReportEnvelope,
  validatePublicSliceAgainstRegistry,
  validateSliceDetails,
  verifyRunManifests,
} from "./mutants.ts"
import { isRegularFile } from "./lib/runtime.ts"

const TEST_SHA = "c1f2a3e6c254fe5790610df35a52dbfce428be22"
const TEST_KEY_FINGERPRINT = "a".repeat(64)
const TEST_REPORT_SHA = "b".repeat(64)

function testPrivateReportMeta(keyFingerprint: string = TEST_KEY_FINGERPRINT): PrivateReportMetadata {
  return {
    filename: PRIVATE_REPORT_FILENAME,
    format: ENCRYPTED_REPORT_FORMAT,
    alg: ENCRYPTED_REPORT_ALG,
    keyFingerprint,
    sha256: TEST_REPORT_SHA,
    bytes: 1024,
  }
}

function derToPem(der: ArrayBuffer, label: "PUBLIC KEY" | "PRIVATE KEY"): string {
  const b64 = Buffer.from(der).toString("base64")
  const lines = b64.match(/.{1,64}/g) ?? []
  return `-----BEGIN ${label}-----\n${lines.join("\n")}\n-----END ${label}-----\n`
}

async function generateTestRsaKeypair(modulusLength: number = MIN_RSA_MODULUS_BITS): Promise<{
  readonly publicPem: string
  readonly privatePem: string
  readonly keyFingerprint: string
  readonly modulusBytes: number
}> {
  const pair = await crypto.subtle.generateKey(
    {
      name: "RSA-OAEP",
      modulusLength,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: "SHA-256",
    },
    true,
    ["wrapKey", "unwrapKey"],
  )
  const spki = await crypto.subtle.exportKey("spki", pair.publicKey)
  const pkcs8 = await crypto.subtle.exportKey("pkcs8", pair.privateKey)
  return {
    publicPem: derToPem(spki, "PUBLIC KEY"),
    privatePem: derToPem(pkcs8, "PRIVATE KEY"),
    keyFingerprint: sha256Hex(new Uint8Array(spki)),
    modulusBytes: modulusLength / 8,
  }
}

const TIMER_RAW_MUTANTS: readonly string[] = [
  "crates/norn-kernel/src/timer_schedule.rs:77:5: replace eligible -> bool with true",
  "crates/norn-kernel/src/timer_schedule.rs:77:5: replace eligible -> bool with false",
  "crates/norn-kernel/src/timer_schedule.rs:77:9: replace <= with > in eligible",
  "crates/norn-kernel/src/timer_schedule.rs:99:5: replace retry_attempt -> u32 with 0",
  "crates/norn-kernel/src/timer_schedule.rs:99:5: replace retry_attempt -> u32 with 1",
  "crates/norn-kernel/src/timer_schedule.rs:100:38: replace match guard generation == incarnation with true in retry_attempt",
  "crates/norn-kernel/src/timer_schedule.rs:100:38: replace match guard generation == incarnation with false in retry_attempt",
  "crates/norn-kernel/src/timer_schedule.rs:100:49: replace == with != in retry_attempt",
  "crates/norn-kernel/src/timer_schedule.rs:121:5: replace double_backoff -> u64 with 0",
  "crates/norn-kernel/src/timer_schedule.rs:121:5: replace double_backoff -> u64 with 1",
  "crates/norn-kernel/src/timer_schedule.rs:122:22: replace match guard sum < cap with true in double_backoff",
  "crates/norn-kernel/src/timer_schedule.rs:122:22: replace match guard sum < cap with false in double_backoff",
  "crates/norn-kernel/src/timer_schedule.rs:122:26: replace < with == in double_backoff",
  "crates/norn-kernel/src/timer_schedule.rs:122:26: replace < with > in double_backoff",
  "crates/norn-kernel/src/timer_schedule.rs:122:26: replace < with <= in double_backoff",
  "crates/norn-kernel/src/timer_schedule.rs:142:5: replace retry_deadline -> u64 with 0",
  "crates/norn-kernel/src/timer_schedule.rs:142:5: replace retry_deadline -> u64 with 1",
  "crates/norn-kernel/src/timer_schedule.rs:143:35: replace match guard generation == incarnation && at > due with true in retry_deadline",
  "crates/norn-kernel/src/timer_schedule.rs:143:35: replace match guard generation == incarnation && at > due with false in retry_deadline",
  "crates/norn-kernel/src/timer_schedule.rs:143:61: replace && with || in retry_deadline",
  "crates/norn-kernel/src/timer_schedule.rs:143:46: replace == with != in retry_deadline",
  "crates/norn-kernel/src/timer_schedule.rs:143:67: replace > with == in retry_deadline",
  "crates/norn-kernel/src/timer_schedule.rs:143:67: replace > with < in retry_deadline",
  "crates/norn-kernel/src/timer_schedule.rs:143:67: replace > with >= in retry_deadline",
  "crates/norn-kernel/src/timer_schedule.rs:151:5: replace earliest -> Option<u64> with None",
  "crates/norn-kernel/src/timer_schedule.rs:151:5: replace earliest -> Option<u64> with Some(0)",
  "crates/norn-kernel/src/timer_schedule.rs:151:5: replace earliest -> Option<u64> with Some(1)",
  "crates/norn-kernel/src/timer_schedule.rs:153:18: replace <= with > in earliest",
  "crates/norn-kernel/src/timer_schedule.rs:173:5: replace dispatch_window -> (usize, bool) with (0, true)",
  "crates/norn-kernel/src/timer_schedule.rs:173:5: replace dispatch_window -> (usize, bool) with (0, false)",
  "crates/norn-kernel/src/timer_schedule.rs:173:5: replace dispatch_window -> (usize, bool) with (1, true)",
  "crates/norn-kernel/src/timer_schedule.rs:173:5: replace dispatch_window -> (usize, bool) with (1, false)",
  "crates/norn-kernel/src/timer_schedule.rs:173:18: replace > with == in dispatch_window",
  "crates/norn-kernel/src/timer_schedule.rs:173:18: replace > with < in dispatch_window",
  "crates/norn-kernel/src/timer_schedule.rs:173:18: replace > with >= in dispatch_window",
  "crates/norn-kernel/src/timer_schedule.rs:191:5: replace wake_after_turn -> Option<u64> with None",
  "crates/norn-kernel/src/timer_schedule.rs:191:5: replace wake_after_turn -> Option<u64> with Some(0)",
  "crates/norn-kernel/src/timer_schedule.rs:191:5: replace wake_after_turn -> Option<u64> with Some(1)",
  "crates/norn-kernel/src/timer_schedule.rs:209:5: replace timer_wake -> Option<u64> with None",
  "crates/norn-kernel/src/timer_schedule.rs:209:5: replace timer_wake -> Option<u64> with Some(0)",
  "crates/norn-kernel/src/timer_schedule.rs:209:5: replace timer_wake -> Option<u64> with Some(1)",
  "crates/norn-kernel/src/timer_schedule.rs:231:5: replace alarm_after_firing -> Option<u64> with None",
  "crates/norn-kernel/src/timer_schedule.rs:231:5: replace alarm_after_firing -> Option<u64> with Some(0)",
  "crates/norn-kernel/src/timer_schedule.rs:231:5: replace alarm_after_firing -> Option<u64> with Some(1)",
  "crates/norn-kernel/src/timer_schedule.rs:239:5: replace jumped_ahead -> bool with true",
  "crates/norn-kernel/src/timer_schedule.rs:239:5: replace jumped_ahead -> bool with false",
  "crates/norn-kernel/src/timer_schedule.rs:240:30: replace > with == in jumped_ahead",
  "crates/norn-kernel/src/timer_schedule.rs:240:30: replace > with < in jumped_ahead",
  "crates/norn-kernel/src/timer_schedule.rs:240:30: replace > with >= in jumped_ahead",
  "crates/norn-kernel/src/timer_schedule.rs:252:5: replace agreed_time -> u64 with 0",
  "crates/norn-kernel/src/timer_schedule.rs:252:5: replace agreed_time -> u64 with 1",
  "crates/norn-kernel/src/timer_schedule.rs:252:14: replace <= with > in agreed_time",
  "crates/norn-kernel/src/timer_schedule.rs:263:5: replace steady_now -> u64 with 0",
  "crates/norn-kernel/src/timer_schedule.rs:263:5: replace steady_now -> u64 with 1",
  "crates/norn-kernel/src/timer_schedule.rs:271:13: replace >= with < in steady_now",
  "crates/norn-kernel/src/timer_schedule.rs:281:5: replace effective_now -> u64 with 0",
  "crates/norn-kernel/src/timer_schedule.rs:281:5: replace effective_now -> u64 with 1",
  "crates/norn-kernel/src/timer_schedule.rs:281:15: replace < with == in effective_now",
  "crates/norn-kernel/src/timer_schedule.rs:281:15: replace < with > in effective_now",
  "crates/norn-kernel/src/timer_schedule.rs:281:15: replace < with <= in effective_now",
  "crates/norn-kernel/src/timer_schedule.rs:289:5: replace deadline -> Option<u64> with None",
  "crates/norn-kernel/src/timer_schedule.rs:289:5: replace deadline -> Option<u64> with Some(0)",
  "crates/norn-kernel/src/timer_schedule.rs:289:5: replace deadline -> Option<u64> with Some(1)",
  "crates/norn-kernel/src/timer_schedule.rs:298:5: replace next_due -> Option<&'a TimerDeadline<'id>> with None",
  "crates/norn-kernel/src/timer_schedule.rs:298:5: replace next_due -> Option<&'a TimerDeadline<'id>> with Some(Box::leak(Box::new(Default::default())))",
] as const

function syntheticFileMutants(file: string, count: number): readonly string[] {
  if (file === "crates/norn-kernel/src/timer_schedule.rs") {
    return TIMER_RAW_MUTANTS
  }
  if (file === "crates/norn-kernel/src/read_token_check.rs") {
    return [
      "crates/norn-kernel/src/read_token_check.rs:95:5: replace validate_read_token -> bool with true",
      "crates/norn-kernel/src/read_token_check.rs:95:5: replace validate_read_token -> bool with false",
      ...Array.from({ length: count - 2 }, (_, i) => `${file}:${i + 1}:1: synthetic mutant ${i}`),
    ]
  }
  return Array.from({ length: count }, (_, i) => `${file}:${i + 1}:1: synthetic mutant ${i}`)
}

function fullRawFileInventory(): Readonly<Record<string, readonly string[]>> {
  return {
    "crates/norn-authz/src/scope_core.rs": syntheticFileMutants("crates/norn-authz/src/scope_core.rs", 4),
    "crates/norn-kernel/src/read_token_check.rs": syntheticFileMutants("crates/norn-kernel/src/read_token_check.rs", 8),
    "crates/norn-kernel/src/version_check.rs": syntheticFileMutants("crates/norn-kernel/src/version_check.rs", 8),
    "crates/norn-kernel/src/world/outbox.rs": syntheticFileMutants("crates/norn-kernel/src/world/outbox.rs", 54),
    "crates/norn-kernel/src/timer_schedule.rs": syntheticFileMutants("crates/norn-kernel/src/timer_schedule.rs", 65),
    "crates/norn-cell/src/outbox_generations.rs": syntheticFileMutants("crates/norn-cell/src/outbox_generations.rs", 90),
    "crates/norn-cell/src/write.rs": syntheticFileMutants("crates/norn-cell/src/write.rs", 325),
  }
}

function sampleVerusRejection(fileName: string, line: number): string {
  return [
    "error: postcondition not satisfied",
    `   --> ${fileName}:${line}:5`,
    "    |",
    `${line}  |     ensures ...`,
    "    |     ----------- failed this postcondition",
    "",
    "error: aborting due to 1 previous error",
    "",
    "verification results:: 16 verified, 1 errors",
  ].join("\n")
}

function validPrivateSlice(
  targetId: string,
  shardIndex: number,
  shardCount: number,
  discoveredIds: readonly string[],
  assignedIds: readonly string[],
): SliceManifest {
  const target = targetById(targetId)
  const isVerus = target.mode === "verus"
  const baselineTestSeconds = isVerus ? 0.63 : 4.2
  const equivForFile =
    isVerus && shardIndex === 0
      ? EQUIVALENT_MUTANTS.filter(item => item.file === target.file).map(item => item.name)
      : []
  return {
    targetId: target.id,
    mode: target.mode,
    package: target.package,
    file: target.file,
    examineRegex: target.examineRegex,
    excludeRegexes: target.excludeRegexes,
    shardIndex,
    shardCount,
    sharding: shardCount > 1 ? SHARDING_STRATEGY : "single",
    testPackages: target.testPackages,
    cargoFeatures: target.cargoFeatures,
    cargoTargets: target.cargoTargets,
    nextestProfile: isVerus ? null : NEXTEST_MUTANTS_PROFILE,
    nextestConfig: isVerus ? null : NEXTEST_MUTANTS_CONFIG_REL,
    nextestFilter: target.nextestFilter,
    reachingReason: target.reachingReason,
    excludedTests: target.excludedTests,
    timeoutMultiplier: target.timeoutMultiplier,
    minimumTestTimeoutSeconds: target.minimumTestTimeoutSeconds,
    buildTimeoutSeconds: target.buildTimeoutSeconds,
    discoveredIds,
    assignedIds,
    caughtIds: isVerus ? [] : assignedIds,
    verusKilledIds: isVerus ? assignedIds : [],
    verusKillEvidence: isVerus
      ? assignedIds.map(id => {
          const lineMatch = /:(\d+):\d+:/.exec(id)
          const line = lineMatch ? Number(lineMatch[1]) : 88
          return {
            id,
            exitCode: 1,
            verified: 16,
            errors: 1,
            allowedStartLine: Math.max(1, line - 15),
            allowedEndLine: line + 10,
            outputExcerpt: sampleVerusRejection("timer_schedule.rs", Math.max(1, line - 5)),
          }
        })
      : [],
    equivalentVerifiedIds: equivForFile,
    equivalentEvidence: equivForFile.map(name => ({
      name,
      exitCode: 0,
      verified: 18,
      errors: 0,
    })),
    missedIds: [],
    timeoutIds: [],
    unviableIds: [],
    unviableEvidence: [],
    infraErrorIds: [],
    duplicateOutcomeIds: [],
    unknownOutcomeIds: [],
    untestedIds: [],
    baseline: {
      summary: "Success",
      buildSeconds: isVerus ? null : 12.5,
      testSeconds: baselineTestSeconds,
      buildExitCode: isVerus ? null : 0,
      testExitCode: 0,
      verusVerifiedCount: isVerus ? 17 : null,
    },
    derivedTestTimeoutSeconds: deriveTestTimeoutSeconds(
      baselineTestSeconds,
      target.timeoutMultiplier,
      target.minimumTestTimeoutSeconds,
    ),
    requiredCaught: evaluateRequiredCaught(target.requiredCaught, isVerus ? [] : assignedIds),
    workingTreeCleanAfter: true,
    deadlineExceeded: false,
    exitCode: 0,
    cargoMutantsVersion: isVerus ? null : "27.1.0",
    verusVersion: isVerus ? VERUS_VERSION : null,
    errors: [],
  }
}

function fullValidManifests(
  rawFiles: Readonly<Record<string, readonly string[]>> = fullRawFileInventory(),
  keyFingerprint: string = TEST_KEY_FINGERPRINT,
): PublicShardManifest[] {
  return MUTANT_SHARDS.map(shard => ({
    schemaVersion: PUBLIC_MANIFEST_SCHEMA_VERSION,
    shardId: shard.id,
    runner: shard.runner,
    commitSha: TEST_SHA,
    generatedAt: "2026-12-27T02:00:00Z",
    completed: true,
    deadlineExceeded: false,
    privateReport: testPrivateReportMeta(keyFingerprint),
    slices: shard.slices.map(slice => {
      const target = targetById(slice.targetId)
      const discovered = filterTargetMutants(rawFiles[target.file]!, target)
      const assigned = selectShardIds(discovered, slice.shardIndex, slice.shardCount)
      const priv = validPrivateSlice(slice.targetId, slice.shardIndex, slice.shardCount, discovered, assigned)
      return toPublicSliceManifest(priv, target).publicSlice
    }),
  }))
}

describe("nightly mutation testing registry and sharding", () => {
  test("all seven mutated files exist, timer_schedule partitions 65 = 8 + 24 + 30 + 3, and every nextest shard has 8..=15 mutants", () => {
    const files = uniqueMutatedFiles(MUTANT_TARGETS)
    assert.equal(files.length, 7)
    assert.equal(MUTANT_TARGETS.length, 9)
    assert.equal(EQUIVALENT_MUTANTS.length, 3)
    for (const { file } of files) {
      assert(isRegularFile(join(REPO, file)), `missing mutated file ${file}`)
    }
    const targetIds = new Set<string>()
    for (const target of MUTANT_TARGETS) {
      assert(!targetIds.has(target.id), `duplicate target ${target.id}`)
      targetIds.add(target.id)
      if (target.mode === "nextest") {
        assert(target.testPackages.length > 0)
        assert(target.nextestFilter.trim().length > 0)
        assert(target.excludedTests.length > 0, `target ${target.id} must declare excluded scope`)
      } else {
        assert.equal(target.testPackages.length, 0)
        assert.equal(target.nextestFilter, "")
      }
      assert(target.shardCount >= 1)
    }

    const timerCore = filterTargetMutants(TIMER_RAW_MUTANTS, targetById("kernel-timer-core"))
    const timerApi = filterTargetMutants(TIMER_RAW_MUTANTS, targetById("kernel-timer-api"))
    const timerVerus = filterTargetMutants(TIMER_RAW_MUTANTS, targetById("kernel-timer-verus"))
    const timerEquiv = EQUIVALENT_MUTANTS.map(item => item.name)
    assert.equal(TIMER_RAW_MUTANTS.length, 65)
    assert.equal(timerCore.length, 8)
    assert.equal(timerApi.length, 24)
    assert.equal(timerVerus.length, 30)
    assert.equal(timerEquiv.length, 3)
    for (const exact of timerEquiv) {
      assert.equal(
        TIMER_RAW_MUTANTS.filter(id => id === exact).length,
        1,
        `equivalent mutant must match exactly one entry: ${exact}`,
      )
    }
    assert.equal(new Set([...timerCore, ...timerApi, ...timerVerus, ...timerEquiv]).size, 65)

    const rawFiles = fullRawFileInventory()
    const shardIds = new Set<string>()
    const coverage = new Map<string, number[]>()
    assert.equal(NEXTEST_MUTANT_SHARDS.length, 37)
    assert.equal(VERUS_MUTANT_SHARDS.length, 1)
    for (const shard of MUTANT_SHARDS) {
      assert(!shardIds.has(shard.id), `duplicate shard ${shard.id}`)
      shardIds.add(shard.id)
      let shardMutants = 0
      for (const slice of shard.slices) {
        const target = targetById(slice.targetId)
        assert.equal(target.mode, shard.runner)
        assert.equal(slice.shardCount, target.shardCount)
        const active = filterTargetMutants(rawFiles[target.file]!, target)
        shardMutants += selectShardIds(active, slice.shardIndex, slice.shardCount).length
        const list = coverage.get(slice.targetId) ?? []
        list.push(slice.shardIndex)
        coverage.set(slice.targetId, list)
      }
      if (shard.runner === "nextest") {
        assert(shardMutants >= 8 && shardMutants <= 15, `shard ${shard.id} has ${shardMutants} mutants (expected 8..=15)`)
      } else {
        assert.equal(shardMutants, 30)
      }
    }

    for (const target of MUTANT_TARGETS) {
      const indices = (coverage.get(target.id) ?? []).sort((a, b) => a - b)
      assert.deepEqual(
        indices,
        Array.from({ length: target.shardCount }, (_, i) => i),
      )
    }
  })

  test("nightly.yml wires mutants-plan rotation, max-parallel 5, mutants-verus, allowlisted artifact uploads, repository public key, and rotation history verification", async () => {
    const repoKeyPath = join(REPO, DEFAULT_REPORT_PUBLIC_KEY_REL)
    assert(isRegularFile(repoKeyPath), `missing committed report public key ${DEFAULT_REPORT_PUBLIC_KEY_REL}`)
    const parsedRepoKey = await parseSpkiPublicKeyPem(readFileSync(repoKeyPath, "utf8"))
    assert.equal(parsedRepoKey.keyFingerprint, REPO_REPORT_PUBLIC_KEY_FINGERPRINT)
    assert(parsedRepoKey.modulusBits >= MIN_RSA_MODULUS_BITS)
    assert.equal(parsedRepoKey.modulusBits, 4096)
    assert.equal(parsedRepoKey.modulusBytes, 512)

    const nightly = readFileSync(join(REPO, ".github/workflows/nightly.yml"), "utf8")
    assert(nightly.includes("mutants_write_bucket:"))
    assert(nightly.includes("mutants-plan:"))
    assert(nightly.includes("mutants.ts plan-matrix"))
    assert(nightly.includes("shard: ${{ fromJSON(needs.mutants-plan.outputs.shards) }}"))
    assert(nightly.includes("mutants-verus:"))
    assert(nightly.includes("mutants.ts run kernel-timer-verus"))
    assert.equal(nightly.split(`--public-key ${DEFAULT_REPORT_PUBLIC_KEY_REL}`).length - 1, 3)
    assert.equal(nightly.split("${{ runner.temp }}/mutants/manifest.json").length - 1, 2)
    assert.equal(nightly.split("${{ runner.temp }}/mutants/private-report.enc.json").length - 1, 2)
    assert(!nightly.includes("path: ${{ runner.temp }}/mutants\n"))
    assert(nightly.includes("path: ${{ runner.temp }}/mutants-manifest/mutants-coverage-manifest.json"))
    assert(nightly.includes("--discover-inventory"))
    assert(nightly.includes("--plan-result"))
    assert(nightly.includes("--shards-result"))
    assert(nightly.includes("--verus-result"))
    assert(nightly.includes("--write-bucket"))
    assert(nightly.includes("--epoch-day"))
    assert(nightly.includes("--history-dir"))
    assert(nightly.includes("--history-status"))
    assert(nightly.includes("workflows/nightly.yml/runs?branch=main&status=completed"))
    assert(
      nightly.includes(
        '.name == "nightly (mutants-kernel-authz)" and .status == "completed" and (.conclusion == "success" or .conclusion == "failure")',
      ),
    )
    assert(!nightly.includes('.workflow_runs[] | select(.conclusion == "success"'))
    assert(nightly.includes(".head_repository.id == .repository.id"))
    assert(nightly.includes("actions: read"))
    const cronMatch = /cron:\s*["'](\d+)\s+(\d+)\s+\*\s+\*\s+\*["']/.exec(nightly)
    assert(cronMatch !== null)
    const cronMinute = Number.parseInt(cronMatch[1]!, 10)
    const cronHour = Number.parseInt(cronMatch[2]!, 10)
    assert.equal((cronHour * 60 + cronMinute) * 60 * 1_000, NIGHTLY_ROTATION_ANCHOR_MS)
    const maxParallelMatch = /mutants-shard:[\s\S]*?max-parallel:\s*(\d+)/.exec(nightly)
    assert.equal(maxParallelMatch?.[1], "5")
    const timeoutMatch = /mutants-shard:[\s\S]*?timeout-minutes:\s*(\d+)/.exec(nightly)
    assert.equal(timeoutMatch?.[1], "75")
    assert(nightly.includes("--deadline-minutes 68"))
    const fullPlan = planMutantsMatrix({ mode: "all", nowMs: Date.UTC(2026, 11, 27) })
    assert.deepEqual(
      fullPlan.nextestShards,
      NEXTEST_MUTANT_SHARDS.map(shard => shard.id),
    )
    assert.deepEqual(fullPlan.deferredShards, [])

    const nextest = readFileSync(join(REPO, NEXTEST_MUTANTS_CONFIG_REL), "utf8")
    assert(nextest.includes("[profile.mutants]"))
    assert(nextest.includes('terminate = "immediate"'))
    assert(nextest.includes("priority = -100"))
  })

  test("4-night cell-write rotation partitions every shard count cleanly, advances across year boundaries, and rejects incomplete runs from coverage history", () => {
    for (let shardCount = 0; shardCount <= 64; shardCount += 1) {
      const buckets = partitionIndicesIntoBuckets(shardCount, WRITE_ROTATION_BUCKETS)
      assert.equal(buckets.length, WRITE_ROTATION_BUCKETS)
      const seen = new Set<number>()
      let minLen = Number.POSITIVE_INFINITY
      let maxLen = 0
      for (const bucket of buckets) {
        minLen = Math.min(minLen, bucket.length)
        maxLen = Math.max(maxLen, bucket.length)
        for (const idx of bucket) {
          assert(!seen.has(idx), `duplicate shard index ${idx} for shardCount=${shardCount}`)
          assert(idx >= 0 && idx < shardCount)
          seen.add(idx)
        }
      }
      assert.equal(seen.size, shardCount)
      assert(maxLen - minLen <= 1)
    }

    const writeShards = MUTANT_SHARDS.filter(s => s.slices.some(sl => sl.targetId === ROTATED_TARGET_ID)).map(s => s.id)
    const rotatedPlans = [0, 1, 2, 3].map(b => planMutantsMatrix({ mode: String(b), nowMs: Date.UTC(2026, 11, 27) }))
    const writeUnion = new Set<string>()
    for (const plan of rotatedPlans) {
      const planWrite = plan.nextestShards.filter(id => id.startsWith("cell-write-"))
      for (const id of planWrite) {
        assert(!writeUnion.has(id), `overlapping cell-write shard ${id}`)
        writeUnion.add(id)
      }
      assert.equal(planWrite.length + plan.deferredShards.length, writeShards.length)
      for (const id of plan.deferredShards) {
        assert(!plan.nextestShards.includes(id))
      }
    }
    assert.deepEqual([...writeUnion].sort(), [...writeShards].sort())

    const yearCrossings = [
      [Date.UTC(2025, 11, 31), Date.UTC(2026, 0, 1)],
      [Date.UTC(2026, 11, 31), Date.UTC(2027, 0, 1)],
      [Date.UTC(2027, 11, 31), Date.UTC(2028, 0, 1)],
      [Date.UTC(2028, 11, 31), Date.UTC(2029, 0, 1)],
    ] as const
    for (const [dec31, jan1] of yearCrossings) {
      const b1 = selectWriteRotationBucket(dec31, WRITE_ROTATION_BUCKETS)
      const b2 = selectWriteRotationBucket(jan1, WRITE_ROTATION_BUCKETS)
      assert.equal(b2, (b1 + 1) % WRITE_ROTATION_BUCKETS)
    }
    const startMs = Date.UTC(2025, 0, 1, 21, 0, 0)
    for (let day = 0; day < 1500; day += 1) {
      const prev = selectWriteRotationBucket(startMs + day * 86_400_000, WRITE_ROTATION_BUCKETS)
      const next = selectWriteRotationBucket(startMs + (day + 1) * 86_400_000, WRITE_ROTATION_BUCKETS)
      assert.equal(next, (prev + 1) % WRITE_ROTATION_BUCKETS)
    }

    const realCronStarts = [
      Date.UTC(2026, 11, 24, 0, 19, 0),
      Date.UTC(2026, 11, 25, 0, 13, 0),
      Date.UTC(2026, 11, 25, 23, 58, 0),
      Date.UTC(2026, 11, 26, 23, 39, 0),
      Date.UTC(2026, 11, 28, 0, 10, 0),
    ] as const
    const realDays = realCronStarts.map(ts => rotationDayUtc(ts))
    const realBuckets = realCronStarts.map(ts => selectWriteRotationBucket(ts, WRITE_ROTATION_BUCKETS))
    for (let i = 1; i < realDays.length; i += 1) {
      assert.equal(realDays[i], realDays[i - 1]! + 1)
      assert.equal(realBuckets[i], (realBuckets[i - 1]! + 1) % WRITE_ROTATION_BUCKETS)
    }

    assert.equal(parseWriteBucketMode("rotate")?.kind, "rotate")
    assert.equal(parseWriteBucketMode("all")?.kind, "all")
    assert.deepEqual(parseWriteBucketMode("3"), { kind: "bucket", bucket: 3 })
    assert.equal(parseWriteBucketMode("4"), null)
    assert.equal(parseWriteBucketMode("bogus"), null)

    const nowDay = rotationDayUtc(Date.UTC(2026, 11, 27, 21, 0, 0))
    const makePrior = (
      bucket: number,
      day: number,
      sha: string,
      overrides: Partial<RunCoverageManifest> = {},
    ): RunCoverageManifest => {
      const indices = partitionIndicesIntoBuckets(22, 4)[bucket]!
      return {
        schemaVersion: PUBLIC_MANIFEST_SCHEMA_VERSION,
        expectedCommitSha: sha,
        planResult: "success",
        shardsResult: "success",
        verusResult: "success",
        epochDay: day,
        dateUtc: epochDayToIsoDate(day),
        rotation: { targetId: ROTATED_TARGET_ID, bucketCount: 4, writeBucket: bucket, partialNight: true },
        commitShas: [sha],
        generatedAt: `${epochDayToIsoDate(day)}T22:00:00.000Z`,
        totalRawFileMutants: 0,
        totalEquivalentMutants: 0,
        totalEquivalentVerified: 0,
        totalDiscovered: 0,
        totalAssigned: 0,
        totalViableTested: 0,
        totalChecked: 0,
        totalCaught: 0,
        totalVerusKilled: 0,
        totalMissed: 0,
        totalTimeout: 0,
        totalUnviable: 0,
        totalInfraErrors: 0,
        totalUntested: 0,
        shardsExpected: [],
        shardsPresent: [],
        shardsDeferred: [],
        historyStatus: "ok",
        bucketCoverage: [],
        equivalentSummary: {
          declaredCount: 0,
          presentCount: 0,
          verifiedByVerusCount: 0,
        },
        targets: [
          {
            targetId: ROTATED_TARGET_ID,
            mode: "nextest",
            package: "norn-cell",
            discoveredTotal: 22,
            assignedTotal: indices.length,
            viableTestedTotal: indices.length,
            checkedTotal: indices.length,
            caught: indices.length,
            verusKilled: 0,
            equivalentVerified: 0,
            missed: 0,
            timeout: 0,
            unviable: 0,
            infraErrors: 0,
            untested: 0,
            shardsExpected: 22,
            shardsScheduled: indices,
            shardsDeferred: [],
            shardsPresent: indices,
            deferredMutantCount: 0,
            maxBaselineTestSeconds: 10,
            maxDerivedTestTimeoutSeconds: 30,
            requiredCaughtOk: true,
            fullyTested: true,
            ok: true,
          },
        ],
        errors: [],
        ok: true,
        ...overrides,
      }
    }

    const untestedBucket2 = makePrior(2, nowDay - 1, "2222222222222222222222222222222222222222", {
      ok: false,
      shardsResult: "failure",
      targets: [
        {
          ...makePrior(2, nowDay - 1, "2222222222222222222222222222222222222222").targets[0]!,
          untested: 1,
          fullyTested: false,
          ok: false,
        },
      ],
    })
    const survivedBucket2 = makePrior(2, nowDay - 1, "2323232323232323232323232323232323232323", {
      ok: false,
      shardsResult: "failure",
      verusResult: "failure",
      targets: [
        {
          ...makePrior(2, nowDay - 1, "2323232323232323232323232323232323232323").targets[0]!,
          caught: 4,
          missed: 1,
          fullyTested: true,
          ok: false,
        },
      ],
    })
    const otherTargetFailedBucket3 = makePrior(3, nowDay, "3434343434343434343434343434343434343434", {
      ok: false,
      shardsResult: "failure",
      verusResult: "failure",
    })
    const cancelledBucket2 = makePrior(2, nowDay, "3333333333333333333333333333333333333333", { shardsResult: "cancelled" })
    const skippedBucket2 = makePrior(2, nowDay, "4444444444444444444444444444444444444444", { shardsResult: "skipped" })
    const nullJobsBucket2 = makePrior(2, nowDay, "5555555555555555555555555555555555555555", {
      planResult: null,
      shardsResult: null,
      verusResult: null,
    })
    const oldShardLayout = makePrior(2, nowDay, "6666666666666666666666666666666666666666", {
      targets: [
        {
          ...makePrior(2, nowDay, "6666666666666666666666666666666666666666").targets[0]!,
          shardsExpected: 40,
        },
      ],
    })
    const oldBucketCount = makePrior(2, nowDay, "7777777777777777777777777777777777777777", {
      rotation: { targetId: ROTATED_TARGET_ID, bucketCount: 2, writeBucket: 0, partialNight: true },
    })
    const futureBucket3 = makePrior(3, nowDay + 1, "8888888888888888888888888888888888888888")
    const outOfRangeDay = makePrior(3, nowDay, "9999999999999999999999999999999999999999", { epochDay: 1e12 })
    const bucket1Indices = partitionIndicesIntoBuckets(22, 4)[1]!
    const mismatchedBucketSelection = makePrior(0, nowDay, "abababababababababababababababababababab", {
      targets: [
        {
          ...makePrior(0, nowDay, "abababababababababababababababababababab").targets[0]!,
          shardsScheduled: bucket1Indices,
          shardsPresent: bucket1Indices,
        },
      ],
    })
    const fullRunAllIndices = Array.from({ length: 22 }, (_, i) => i)
    const fullRunPrior = makePrior(0, nowDay - 1, "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd", {
      rotation: { targetId: ROTATED_TARGET_ID, bucketCount: 4, writeBucket: null, partialNight: false },
      targets: [
        {
          ...makePrior(0, nowDay - 1, "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd").targets[0]!,
          assignedTotal: 22,
          viableTestedTotal: 22,
          checkedTotal: 22,
          caught: 22,
          shardsScheduled: fullRunAllIndices,
          shardsPresent: fullRunAllIndices,
        },
      ],
    })
    assert.deepEqual(extractCompletedBuckets(untestedBucket2, 22, 4), [])
    const survivedObs = extractCompletedBuckets(survivedBucket2, 22, 4)
    assert.equal(survivedObs.length, 1)
    assert.equal(survivedObs[0]!.bucket, 2)
    assert.equal(survivedObs[0]!.passed, false)
    const otherFailedObs = extractCompletedBuckets(otherTargetFailedBucket3, 22, 4)
    assert.equal(otherFailedObs.length, 1)
    assert.equal(otherFailedObs[0]!.bucket, 3)
    assert.equal(otherFailedObs[0]!.passed, true)
    assert.deepEqual(extractCompletedBuckets(cancelledBucket2, 22, 4), [])
    assert.deepEqual(extractCompletedBuckets(skippedBucket2, 22, 4), [])
    assert.deepEqual(extractCompletedBuckets(nullJobsBucket2, 22, 4), [])
    assert.deepEqual(extractCompletedBuckets(oldShardLayout, 22, 4), [])
    assert.deepEqual(extractCompletedBuckets(oldBucketCount, 22, 4), [])
    assert.deepEqual(extractCompletedBuckets(outOfRangeDay, 22, 4), [])
    assert.deepEqual(extractCompletedBuckets(mismatchedBucketSelection, 22, 4), [])
    assert.deepEqual(
      extractCompletedBuckets(
        makePrior(2, nowDay, "d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1", { ok: true, shardsResult: "failure" }),
        22,
        4,
      ),
      [],
    )
    assert.deepEqual(
      extractCompletedBuckets(
        makePrior(2, nowDay, "d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2", {
          ok: false,
          shardsResult: "failure",
          targets: [
            {
              ...makePrior(2, nowDay, "d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2").targets[0]!,
              missed: 0,
              fullyTested: true,
              ok: false,
            },
          ],
        }),
        22,
        4,
      ),
      [],
    )
    assert.deepEqual(
      extractCompletedBuckets(
        makePrior(2, nowDay, "d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3", {
          ok: false,
          shardsResult: "success",
          targets: [
            {
              ...makePrior(2, nowDay, "d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3").targets[0]!,
              caught: 4,
              missed: 1,
              fullyTested: true,
              ok: false,
            },
          ],
        }),
        22,
        4,
      ),
      [],
    )
    assert.deepEqual(
      extractCompletedBuckets(
        makePrior(2, nowDay, "d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4", {
          targets: [
            {
              ...makePrior(2, nowDay, "d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4").targets[0]!,
              checkedTotal: 0,
            },
          ],
        }),
        22,
        4,
      ),
      [],
    )
    const dupIdxPrior = makePrior(2, nowDay, "d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5")
    assert.deepEqual(
      extractCompletedBuckets(
        {
          ...dupIdxPrior,
          targets: [
            {
              ...dupIdxPrior.targets[0]!,
              shardsPresent: [...dupIdxPrior.targets[0]!.shardsPresent, dupIdxPrior.targets[0]!.shardsPresent[0]!],
            },
          ],
        },
        22,
        4,
      ),
      [],
    )
    assert.equal(extractCompletedBuckets(fullRunPrior, 22, 4).length, 4)
    assert.deepEqual(
      extractCompletedBuckets(
        {
          ...fullRunPrior,
          targets: [
            {
              ...fullRunPrior.targets[0]!,
              discoveredTotal: 325,
              assignedTotal: 1,
              checkedTotal: 1,
            },
          ],
        },
        22,
        4,
      ),
      [],
    )
    assert.deepEqual(
      extractCompletedBuckets(
        {
          ...makePrior(2, nowDay, "d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6"),
          targets: [
            makePrior(2, nowDay, "d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6").targets[0]!,
            {
              ...makePrior(2, nowDay, "d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6").targets[0]!,
              fullyTested: false,
              ok: false,
              untested: 1,
            },
          ],
        },
        22,
        4,
      ),
      [],
    )
    assert.deepEqual(
      extractCompletedBuckets(
        makePrior(2, nowDay, "d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7", {
          expectedCommitSha: "e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7",
        }),
        22,
        4,
      ),
      [],
    )

    assert.equal(
      parsePriorManifest({
        schemaVersion: PUBLIC_MANIFEST_SCHEMA_VERSION,
        ok: true,
        generatedAt: "2026-12-27T00:00:00Z",
        commitShas: ["a"],
        targets: [null],
      }),
      null,
    )
    assert.equal(
      parsePriorManifest({
        ...makePrior(0, nowDay, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
        schemaVersion: 3,
      }),
      null,
    )
    assert.equal(
      parsePriorManifest({
        ...makePrior(0, nowDay, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
        epochDay: 1e12,
      }),
      null,
    )
    assert.equal(
      parsePriorManifest({
        ...makePrior(0, nowDay, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
        targets: [
          {
            ...makePrior(0, nowDay, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa").targets[0]!,
            shardsPresent: "bad" as unknown as number[],
          },
        ],
      }),
      null,
    )
    assert.notEqual(parsePriorManifest(makePrior(0, nowDay, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")), null)
    assert.deepEqual(loadPriorManifests("/nonexistent-mutants-history-dir"), {
      manifests: [],
      skippedFiles: [],
      readError: false,
    })

    const statuses = computeBucketCoverageStatuses(
      [
        makePrior(0, nowDay, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
        makePrior(1, nowDay - 4, "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"),
        makePrior(2, nowDay - 5, "cccccccccccccccccccccccccccccccccccccccc"),
        untestedBucket2,
        cancelledBucket2,
        skippedBucket2,
        nullJobsBucket2,
        oldShardLayout,
        oldBucketCount,
        futureBucket3,
        outOfRangeDay,
      ],
      nowDay,
      22,
      4,
    )
    assert.equal(statuses[0]!.stale, false)
    assert.equal(statuses[0]!.lastCompletePassed, true)
    assert.equal(statuses[0]!.ageNights, 0)
    assert.equal(statuses[1]!.stale, false)
    assert.equal(statuses[1]!.lastCompletePassed, true)
    assert.equal(statuses[1]!.ageNights, 4)
    assert.equal(statuses[2]!.stale, true)
    assert.equal(statuses[2]!.ageNights, 5)
    assert.equal(statuses[2]!.lastCompleteCommitSha, "cccccccccccccccccccccccccccccccccccccccc")
    assert.equal(statuses[3]!.stale, true)
    assert.equal(statuses[3]!.lastCompleteDateUtc, null)
    assert.equal(statuses[3]!.lastCompletePassed, null)
    assert.equal(statuses[3]!.ageNights, null)

    const statusesWithSurvivors = computeBucketCoverageStatuses(
      [
        makePrior(0, nowDay, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
        survivedBucket2,
        otherTargetFailedBucket3,
      ],
      nowDay,
      22,
      4,
    )
    assert.equal(statusesWithSurvivors[2]!.stale, false)
    assert.equal(statusesWithSurvivors[2]!.lastCompletePassed, false)
    assert.equal(statusesWithSurvivors[2]!.lastCompleteCommitSha, "2323232323232323232323232323232323232323")
    assert.equal(statusesWithSurvivors[3]!.stale, false)
    assert.equal(statusesWithSurvivors[3]!.lastCompletePassed, true)
  })

  test("span replacement, Verus version and postcondition rejection parser, inverted-span resilience, and equivalence proof builder", () => {
    assert.equal(
      parseVerusVersion("Verus\n  Version: 0.2026.11.22.1ce6a59\n  Profile: release\n"),
      VERUS_VERSION,
    )
    assert.equal(parseVerusVersion("Verus\n"), null)

    const timerSrc = readFileSync(join(REPO, "crates/norn-kernel/src/timer_schedule.rs"), "utf8")
    const applied = applySpanReplacement(
      timerSrc,
      { start: { line: 99, column: 5 }, end: { line: 107, column: 6 } },
      "0",
    )
    assert.equal(applied.lineDelta, -8)
    assert(applied.mutatedSource.includes("pub const fn retry_attempt(incarnation: u64, previous: Option<(u64, u32)>) -> u32 {\n    0\n}"))

    const equivEntry: MutantJsonEntry = {
      name: EQUIVALENT_MUTANTS[0]!.name,
      file: "crates/norn-kernel/src/timer_schedule.rs",
      replacement: "<=",
      span: { start: { line: 122, column: 26 }, end: { line: 122, column: 27 } },
      function: {
        function_name: "double_backoff",
        return_type: "-> u64",
        span: { start: { line: 110, column: 1 }, end: { line: 125, column: 2 } },
      },
    }
    const equivSrc = buildVerusEquivalenceSource(timerSrc, equivEntry, 0)
    assert(equivSrc.includes("verus_spec(r => ensures r.0 == r.1)"))
    assert(equivSrc.includes("fn __norn_equiv_check_0(delay: u64, cap: u64) -> (u64, u64)"))
    assert(equivSrc.includes("Some(sum) if sum < cap => sum,"))
    assert(equivSrc.includes("Some(sum) if sum <= cap => sum,"))

    const retryEquiv: MutantJsonEntry = {
      name: EQUIVALENT_MUTANTS[1]!.name,
      file: "crates/norn-kernel/src/timer_schedule.rs",
      replacement: ">=",
      span: { start: { line: 143, column: 67 }, end: { line: 143, column: 68 } },
      function: {
        function_name: "retry_deadline",
        return_type: "-> u64",
        span: { start: { line: 127, column: 1 }, end: { line: 146, column: 2 } },
      },
    }
    const retryEquivSrc = buildVerusEquivalenceSource(timerSrc, retryEquiv, 1)
    assert(
      retryEquivSrc.includes(
        "fn __norn_equiv_check_1(due: u64, incarnation: u64, retry: Option<(u64, u64)>) -> (u64, u64)",
      ),
    )

    const earlyReturnEntry: MutantJsonEntry = {
      name: "crates/norn-kernel/src/timer_schedule.rs:100:49: replace == with != in retry_attempt",
      file: "crates/norn-kernel/src/timer_schedule.rs",
      replacement: "!=",
      span: { start: { line: 100, column: 49 }, end: { line: 100, column: 51 } },
      function: {
        function_name: "retry_attempt",
        return_type: "-> u32",
        span: { start: { line: 86, column: 1 }, end: { line: 108, column: 2 } },
      },
    }
    assert.throws(() => buildVerusEquivalenceSource(timerSrc, earlyReturnEntry, 9), /early return/)

    const contractLineReject = sampleVerusRejection("timer_schedule.rs", 88)
    assert.deepEqual(parseVerusSummaries(contractLineReject), [{ verified: 16, errors: 1 }])
    assert.equal(checkVerusPostconditionRejection(1, contractLineReject, "timer_schedule.rs", 86, 100), true)
    assert.equal(checkVerusPostconditionRejection(1, contractLineReject, "timer_schedule.rs", 110, 125), false)
    assert.equal(checkVerusPostconditionRejection(0, contractLineReject, "timer_schedule.rs", 86, 100), false)

    const bodyLineReject = sampleVerusRejection("timer_schedule.rs", 99)
    assert.equal(checkVerusPostconditionRejection(1, bodyLineReject, "timer_schedule.rs", 86, 100), true)

    const parseErr = [
      "error: expected expression, found `}`",
      "   --> timer_schedule.rs:99:5",
      "",
      "error: aborting due to 1 previous error",
    ].join("\n")
    assert.equal(checkVerusPostconditionRejection(1, parseErr, "timer_schedule.rs", 86, 100), false)

    const zeroErr = "verification results:: 17 verified, 0 errors\n"
    assert.equal(checkVerusPostconditionRejection(1, zeroErr, "timer_schedule.rs", 86, 100), false)

    const noisyVerusOutput = [
      ...Array.from({ length: 120 }, (_, i) => `warning: unused variable: \`x_${i}\`\n   --> timer_schedule.rs:98:1\n`),
      contractLineReject,
    ].join("\n")
    const excerpt = extractVerusRejectionExcerpt(noisyVerusOutput)
    assert.equal(excerpt.includes("unused variable"), false)
    assert.equal(checkVerusPostconditionRejection(1, excerpt, "timer_schedule.rs", 86, 100), true)

    const bounds = computeCanonicalVerusBounds(timerSrc, [
      {
        name: "crates/norn-kernel/src/timer_schedule.rs:99:5: replace retry_attempt -> u32 with 0",
        file: "crates/norn-kernel/src/timer_schedule.rs",
        replacement: "0",
        span: { start: { line: 99, column: 5 }, end: { line: 107, column: 6 } },
        function: {
          function_name: "retry_attempt",
          span: { start: { line: 86, column: 1 }, end: { line: 108, column: 2 } },
        },
      },
      {
        name: "crates/norn-kernel/src/timer_schedule.rs:2:9: inverted span canary",
        file: "crates/norn-kernel/src/timer_schedule.rs",
        replacement: "0",
        span: { start: { line: 2, column: 9 }, end: { line: 2, column: 3 } },
        function: {
          function_name: "bad",
          span: { start: { line: 1, column: 1 }, end: { line: 3, column: 2 } },
        },
      },
    ])
    assert.deepEqual(
      bounds.get("crates/norn-kernel/src/timer_schedule.rs:99:5: replace retry_attempt -> u32 with 0"),
      { start: 86, end: 100 },
    )
    assert.equal(bounds.has("crates/norn-kernel/src/timer_schedule.rs:2:9: inverted span canary"), false)
  })

  test("clean baseline, build-phase config forwarding, real child-process Actions env stripping, regex filters, and derived timeouts", async () => {
    const cfg = "/repo/scripts/ci/mutants-nextest.toml"
    const timerCore = targetById("kernel-timer-core")
    const buildArgs = buildBaselineBuildArgs(timerCore, cfg)
    assert(buildArgs.includes("--no-run"))
    assert(buildArgs.includes("norn-cell"))
    assert(!buildArgs.includes("norn-api"))
    assert(!buildArgs.includes("--lib"))
    assert(buildArgs.includes("--test"))
    assert(buildArgs.includes("suites"))

    const timerApi = targetById("kernel-timer-api")
    const apiBuildArgs = buildBaselineBuildArgs(timerApi, cfg)
    assert(apiBuildArgs.includes("norn-api"))
    assert(!apiBuildArgs.includes("norn-cell"))
    assert.equal(apiBuildArgs[apiBuildArgs.indexOf("--features") + 1], "norn-api/native,norn-api/datafusion")
    assert(apiBuildArgs.includes("--lib"))

    const readToken = targetById("kernel-read-token")
    assert.deepEqual(readToken.testPackages, ["norn-kernel"])
    assert.deepEqual(readToken.cargoTargets, ["--lib"])
    assert(readToken.nextestFilter.includes("read_envelope::tests::"))

    const cellOutbox = targetById("cell-outbox-generations")
    assert(cellOutbox.nextestFilter.includes("outbox_generations::tests::"))
    assert.deepEqual(cellOutbox.cargoTargets, ["--lib", "--test", "suites"])

    const cellWrite = targetById("cell-write")
    assert.deepEqual(cellWrite.cargoTargets, ["--lib", "--test", "suites"])

    const testArgs = buildBaselineTestArgs(timerCore, cfg)
    assert(!testArgs.includes("--no-run"))
    assert(testArgs.includes("--no-tests=fail"))
    assert(testArgs.includes("-E"))
    assert(testArgs.includes(timerCore.nextestFilter))
    assert(testArgs.includes("--test"))
    assert(testArgs.includes("suites"))

    const apiTestArgs = buildBaselineTestArgs(timerApi, cfg)
    assert.equal(apiTestArgs[apiTestArgs.indexOf("--features") + 1], "norn-api/native,norn-api/datafusion")
    assert(apiTestArgs.includes("--lib"))

    const sanitized = sanitizeMutantsEnv({ PATH: "/usr/bin", NEXTEST_PROFILE: "mutants", GITHUB_ACTIONS: "true" })
    assert.equal(sanitized.PATH, "/usr/bin")
    assert.equal("NEXTEST_PROFILE" in sanitized, false)
    assert.equal(sanitized.GITHUB_ACTIONS, "true")

    const cargoMutantsEnv = sanitizeCargoMutantsEnv({
      PATH: "/usr/bin",
      RUSTUP_TOOLCHAIN: "1.100.0",
      NEXTEST_PROFILE: "mutants",
      CI: "true",
      GITHUB_ACTIONS: "true",
      ACTIONS_RUNTIME_URL: "https://actions.example.invalid",
      ACTIONS_ID_TOKEN_REQUEST_URL: "https://token.example.invalid",
      GITHUB_WORKFLOW: "Nightly",
      GITHUB_RUN_ID: "12345",
      GITHUB_STEP_SUMMARY: "/tmp/summary.md",
      RUNNER_TEMP: "/tmp/runner",
      RUNNER_OS: "Linux",
    })
    assert.deepEqual(cargoMutantsEnv, {
      PATH: "/usr/bin",
      RUSTUP_TOOLCHAIN: "1.100.0",
    })

    const savedEnv = {
      CI: process.env.CI,
      ACTIONS_RUNTIME_URL: process.env.ACTIONS_RUNTIME_URL,
      ACTIONS_ID_TOKEN_REQUEST_URL: process.env.ACTIONS_ID_TOKEN_REQUEST_URL,
      GITHUB_ACTIONS: process.env.GITHUB_ACTIONS,
      GITHUB_RUN_ID: process.env.GITHUB_RUN_ID,
      RUNNER_TEMP: process.env.RUNNER_TEMP,
      NEXTEST_PROFILE: process.env.NEXTEST_PROFILE,
    }
    try {
      process.env.CI = "true"
      process.env.ACTIONS_RUNTIME_URL = "https://actions.example.invalid"
      process.env.ACTIONS_ID_TOKEN_REQUEST_URL = "https://token.example.invalid"
      process.env.GITHUB_ACTIONS = "true"
      process.env.GITHUB_RUN_ID = "99999"
      process.env.RUNNER_TEMP = "/tmp/fake-runner"
      process.env.NEXTEST_PROFILE = "mutants"
      const childEnv = sanitizeCargoMutantsEnv({
        PATH: process.env.PATH ?? "/usr/bin",
        CI: "true",
        ACTIONS_RUNTIME_URL: "https://actions.example.invalid",
        ACTIONS_ID_TOKEN_REQUEST_URL: "https://token.example.invalid",
        GITHUB_ACTIONS: "true",
        GITHUB_RUN_ID: "99999",
        RUNNER_TEMP: "/tmp/fake-runner",
        NEXTEST_PROFILE: "mutants",
        SENTINEL_KEEP: "present",
      })
      const probe = await Effect.runPromise(
        runCaptureExact(
          [
            process.execPath,
            "-e",
            "console.log(JSON.stringify({ci:process.env.CI??null,actionsRuntime:process.env.ACTIONS_RUNTIME_URL??null,actionsToken:process.env.ACTIONS_ID_TOKEN_REQUEST_URL??null,gha:process.env.GITHUB_ACTIONS??null,runId:process.env.GITHUB_RUN_ID??null,runnerTemp:process.env.RUNNER_TEMP??null,nextest:process.env.NEXTEST_PROFILE??null,keep:process.env.SENTINEL_KEEP??null}))",
          ],
          REPO,
          childEnv,
        ),
      )
      assert.equal(probe.exitCode, 0)
      assert.deepEqual(JSON.parse(probe.stdout), {
        ci: null,
        actionsRuntime: null,
        actionsToken: null,
        gha: null,
        runId: null,
        runnerTemp: null,
        nextest: null,
        keep: "present",
      })
    } finally {
      for (const [k, v] of Object.entries(savedEnv)) {
        if (v === undefined) delete process.env[k]
        else process.env[k] = v
      }
    }

    const derived = deriveTestTimeoutSeconds(10.0004, 3, 20)
    assert.equal(derived, 31)
    assert.equal(deriveTestTimeoutSeconds(0.5, 3, 20), 20)

    const runArgs = buildRunMutantsArgs(
      timerApi,
      { targetId: timerApi.id, shardIndex: 1, shardCount: 2 },
      "/tmp/private-out",
      derived!,
      cfg,
    )
    const sep = runArgs.indexOf("--")
    assert(sep > 0)
    const buildAndGlobalArgs = runArgs.slice(0, sep)
    const testOnlyArgs = runArgs.slice(sep + 1)
    assert(buildAndGlobalArgs.includes("--in-place"))
    assert(buildAndGlobalArgs.includes("--colors=never"))
    assert(buildAndGlobalArgs.includes("--baseline=skip"))
    assert.equal(buildAndGlobalArgs[buildAndGlobalArgs.indexOf("--timeout") + 1], "31")
    assert.equal(buildAndGlobalArgs[buildAndGlobalArgs.indexOf("--build-timeout") + 1], String(DEFAULT_BUILD_TIMEOUT_SECONDS))
    assert(buildAndGlobalArgs.includes("--cargo-arg=--config-file"))
    assert(buildAndGlobalArgs.includes(`--cargo-arg=${cfg}`))
    assert(buildAndGlobalArgs.includes("--cargo-arg=--profile"))
    assert(buildAndGlobalArgs.includes(`--cargo-arg=${NEXTEST_MUTANTS_PROFILE}`))
    assert(buildAndGlobalArgs.includes("--cargo-arg=--features"))
    assert(buildAndGlobalArgs.includes("--cargo-arg=norn-api/native,norn-api/datafusion"))
    assert(buildAndGlobalArgs.includes("--cargo-arg=--lib"))
    assert(buildAndGlobalArgs.includes("--re"))
    assert(buildAndGlobalArgs.includes("--exclude-re"))
    assert.equal(buildAndGlobalArgs[buildAndGlobalArgs.indexOf("--shard") + 1], "1/2")
    assert(testOnlyArgs.includes("--no-tests=fail"))

    assert.deepEqual(
      buildRawFileListArgs("norn-kernel", "crates/norn-kernel/src/timer_schedule.rs"),
      [
        "cargo",
        "mutants",
        "--list",
        "--json",
        "--cargo-arg=--locked",
        "-p",
        "norn-kernel",
        "-f",
        "crates/norn-kernel/src/timer_schedule.rs",
      ],
    )
    assert(buildListMutantsArgs(timerCore).includes("--re"))
    assert(buildListMutantsArgs(timerCore).includes("--exclude-re"))
  })

  test("classifyOutcomes validates exit 100 kills, same-diagnostic rustc unviables, const-assert files, and infra errors", () => {
    const mutatedFile = "crates/norn-kernel/src/world/outbox.rs"
    const goodCompileLog = [
      "error[E0277]: the trait bound `OutboxCommand: Default` is not satisfied",
      "   --> crates/norn-kernel/src/world/outbox.rs:142:5",
    ].join("\n")
    const otherFileCompileLog = [
      "warning: unused variable: `x`",
      "   --> crates/norn-kernel/src/world/outbox.rs:10:5",
      "",
      "error[E0277]: the trait bound `Other: Default` is not satisfied",
      "   --> crates/norn-cell/src/write.rs:10:5",
    ].join("\n")
    const constAssertVersionLog = [
      "warning: unused variable: `version`",
      "   --> crates/norn-kernel/src/version_check.rs:42:35",
      "",
      "error[E0080]: evaluation panicked: assertion failed: matches!(FactVersion::ABSENT.checked_next(), Some(FactVersion(1)))",
      "   --> crates/norn-kernel/src/cell_host.rs:75:5",
    ].join("\n")
    const cargoInfraLog = "error: the lock file Cargo.lock needs to be updated but --locked was passed\n"

    const goodDiag = extractRustCompileDiagnostics(goodCompileLog, [mutatedFile])
    assert.deepEqual(goodDiag.errorCodes, ["E0277"])
    assert.equal(goodDiag.matchedFile, true)
    assert(goodDiag.diagnosticExcerpt.includes("crates/norn-kernel/src/world/outbox.rs:142:5"))

    const crossBlockDiag = extractRustCompileDiagnostics(otherFileCompileLog, [mutatedFile])
    assert.deepEqual(crossBlockDiag.errorCodes, [])
    assert.equal(crossBlockDiag.matchedFile, false)

    const versionTarget = targetById("kernel-version")
    const constAssertDiag = extractRustCompileDiagnostics(constAssertVersionLog, [
      versionTarget.file,
      ...versionTarget.unviableDiagnosticFiles,
    ])
    assert.deepEqual(constAssertDiag.errorCodes, ["E0080"])
    assert.equal(constAssertDiag.matchedFile, true)
    assert.equal(
      extractRustCompileDiagnostics(constAssertVersionLog, [versionTarget.file]).matchedFile,
      false,
    )

    const infraDiag = extractRustCompileDiagnostics(cargoInfraLog, [mutatedFile])
    assert.deepEqual(infraDiag.errorCodes, [])
    assert.equal(infraDiag.matchedFile, false)

    const logs: Record<string, string> = {
      "log/m3.log": goodCompileLog,
      "log/m4.log": cargoInfraLog,
      "log/m7.log": otherFileCompileLog,
    }
    const assigned = ["m1", "m2", "m3", "m4", "m5", "m6", "m7"]
    const classified = classifyOutcomes(
      assigned,
      {
        outcomes: [
          {
            scenario: { Mutant: { name: "m1" } },
            summary: "CaughtMutant",
            phase_results: [
              { phase: "Build", process_status: "Success" },
              { phase: "Test", process_status: { Failure: NEXTEST_TEST_RUN_FAILED_CODE } },
            ],
          },
          {
            scenario: { Mutant: { name: "m1" } },
            summary: "MissedMutant",
            phase_results: [
              { phase: "Build", process_status: "Success" },
              { phase: "Test", process_status: "Success" },
            ],
          },
          {
            scenario: { Mutant: { name: "m2" } },
            summary: "CaughtMutant",
            phase_results: [
              { phase: "Build", process_status: "Success" },
              { phase: "Test", process_status: { Failure: 4 } },
            ],
          },
          {
            scenario: { Mutant: { name: "m3" } },
            summary: "Unviable",
            log_path: "log/m3.log",
            phase_results: [{ phase: "Build", process_status: { Failure: CARGO_COMPILE_FAILED_CODE } }],
          },
          {
            scenario: { Mutant: { name: "m4" } },
            summary: "Unviable",
            log_path: "log/m4.log",
            phase_results: [{ phase: "Build", process_status: { Failure: CARGO_COMPILE_FAILED_CODE } }],
          },
          {
            scenario: { Mutant: { name: "m7" } },
            summary: "Unviable",
            log_path: "log/m7.log",
            phase_results: [{ phase: "Build", process_status: { Failure: CARGO_COMPILE_FAILED_CODE } }],
          },
          {
            scenario: { Mutant: { name: "m5" } },
            summary: "MissedMutant",
            phase_results: [
              { phase: "Build", process_status: "Success" },
              { phase: "Test", process_status: "Success" },
            ],
          },
          {
            scenario: { Mutant: { name: "m_unknown" } },
            summary: "CaughtMutant",
            phase_results: [
              { phase: "Build", process_status: "Success" },
              { phase: "Test", process_status: { Failure: NEXTEST_TEST_RUN_FAILED_CODE } },
            ],
          },
        ],
      },
      [mutatedFile],
      path => logs[path] ?? null,
    )
    assert.deepEqual(classified.caughtIds, ["m1"])
    assert.deepEqual(classified.duplicateOutcomeIds, ["m1"])
    assert.deepEqual(classified.unknownOutcomeIds, ["m_unknown"])
    assert.deepEqual(classified.unviableIds, ["m3"])
    assert.equal(classified.unviableEvidence.length, 1)
    assert.deepEqual(classified.unviableEvidence[0]!.errorCodes, ["E0277"])
    assert(classified.unviableEvidence[0]!.diagnosticExcerpt.includes("error[E0277]"))
    assert.deepEqual(classified.infraErrorIds, ["m2", "m4", "m7"])
    assert.deepEqual(classified.missedIds, ["m5"])
    assert.deepEqual(classified.untestedIds, ["m6"])
  })

  test("let-chain unviable exception accepts only the exact message on the exact mutated file, line, column, and operator", () => {
    const writeFile = "crates/norn-cell/src/write.rs"
    const otherAllowed = "crates/norn-kernel/src/cell_host.rs"
    const mutantOk = "crates/norn-cell/src/write.rs:509:13: replace && with || in Writer<'a, E>::verify_mutation_scopes"
    const mutantWrongMsg = "crates/norn-cell/src/write.rs:510:13: replace && with || in Writer<'a, E>::verify_mutation_scopes"
    const mutantWrongLine = "crates/norn-cell/src/write.rs:511:13: replace && with || in Writer<'a, E>::verify_mutation_scopes"
    const mutantWrongFile = "crates/norn-cell/src/write.rs:512:13: replace && with || in Writer<'a, E>::verify_mutation_scopes"
    const mutantExtraText = "crates/norn-cell/src/write.rs:513:13: replace && with || in Writer<'a, E>::verify_mutation_scopes"
    const mutantWrongCol = "crates/norn-cell/src/write.rs:514:13: replace && with || in Writer<'a, E>::verify_mutation_scopes"
    const mutantRelPath = "crates/norn-cell/src/write.rs:515:13: replace && with || in Writer<'a, E>::verify_mutation_scopes"
    const mutantWrongOp = "crates/norn-cell/src/write.rs:516:13: replace == with != in Writer<'a, E>::verify_mutation_scopes"
    const mutantSecondaryArrow =
      "crates/norn-cell/src/write.rs:517:13: replace && with || in Writer<'a, E>::verify_mutation_scopes"
    const mutantHelpArrow =
      "crates/norn-cell/src/write.rs:518:13: replace && with || in Writer<'a, E>::verify_mutation_scopes"

    assert.deepEqual(parseMutantLocation(mutantOk), {
      file: writeFile,
      line: 509,
      column: 13,
      isLetChainOr: true,
    })
    assert.deepEqual(parseMutantLocation(mutantWrongOp), {
      file: writeFile,
      line: 516,
      column: 13,
      isLetChainOr: false,
    })
    assert.equal(parseMutantLocation("unstructured-name"), null)

    const exactLetChainLog = [
      `error: ${LET_CHAIN_OR_ERROR_MESSAGE}`,
      "   --> crates/norn-cell/src/write.rs:509:13",
      "    |",
      "509 |             || found != self.batch.scope",
      "    |             ^^",
    ].join("\n")
    const otherUncodedLog = [
      "error: expected expression, found `||`",
      "   --> crates/norn-cell/src/write.rs:510:13",
      "    |",
      "510 |             || found != self.batch.scope",
    ].join("\n")
    const wrongLineLog = [
      `error: ${LET_CHAIN_OR_ERROR_MESSAGE}`,
      "   --> crates/norn-cell/src/write.rs:512:13",
      "    |",
      "512 |             || found != self.batch.scope",
    ].join("\n")
    const wrongFileLog = [
      `error: ${LET_CHAIN_OR_ERROR_MESSAGE}`,
      "   --> crates/norn-kernel/src/cell_host.rs:512:13",
      "    |",
      "512 |             || found != self.batch.scope",
    ].join("\n")
    const extraHeaderTextLog = [
      `error: ${LET_CHAIN_OR_ERROR_MESSAGE} (extra)`,
      "   --> crates/norn-cell/src/write.rs:513:13",
    ].join("\n")
    const wrongColLog = [
      `error: ${LET_CHAIN_OR_ERROR_MESSAGE}`,
      "   --> crates/norn-cell/src/write.rs:514:14",
    ].join("\n")
    const relPathLog = [
      `error: ${LET_CHAIN_OR_ERROR_MESSAGE}`,
      "   --> src/write.rs:515:13",
    ].join("\n")
    const wrongOpLog = [
      `error: ${LET_CHAIN_OR_ERROR_MESSAGE}`,
      "   --> crates/norn-cell/src/write.rs:516:13",
    ].join("\n")
    const secondaryArrowLog = [
      `error: ${LET_CHAIN_OR_ERROR_MESSAGE}`,
      "   --> crates/norn-cell/src/write.rs:999:1",
      "    |",
      "   --> crates/norn-cell/src/write.rs:517:13",
    ].join("\n")
    const helpArrowLog = [
      `error: ${LET_CHAIN_OR_ERROR_MESSAGE}`,
      "   --> crates/norn-kernel/src/cell_host.rs:10:1",
      "    |",
      "help: see also",
      "   --> crates/norn-cell/src/write.rs:518:13",
    ].join("\n")
    const codedHelpArrowLog = [
      "error[E0277]: the trait bound `Other: Default` is not satisfied",
      "   --> crates/other/src/lib.rs:10:1",
      "    |",
      "help: required by",
      "   --> crates/norn-cell/src/write.rs:518:13",
    ].join("\n")
    assert.equal(extractRustCompileDiagnostics(codedHelpArrowLog, [writeFile]).matchedFile, false)

    const longBlock1 = [
      "error[E0277]: first long error",
      "   --> crates/norn-cell/src/write.rs:10:1",
      "    |",
      `10  | ${"x".repeat(4000)}`,
    ].join("\n")
    const longBlock2 = [
      "error[E0308]: second error beyond 4096 bytes",
      "   --> crates/norn-cell/src/write.rs:20:1",
    ].join("\n")
    assert(longBlock1.length <= 4096)
    assert(longBlock1.length + 2 + longBlock2.length > 4096)
    const longParsed = extractRustCompileDiagnostics(`${longBlock1}\n\n${longBlock2}`, [writeFile])
    assert.deepEqual(longParsed.errorCodes, ["E0277"])
    assert.deepEqual(
      extractRustCompileDiagnostics(longParsed.diagnosticExcerpt, [writeFile]).errorCodes,
      longParsed.errorCodes,
    )

    const logs: Record<string, string> = {
      "log/ok.log": exactLetChainLog,
      "log/msg.log": otherUncodedLog,
      "log/line.log": wrongLineLog,
      "log/file.log": wrongFileLog,
      "log/extra.log": extraHeaderTextLog,
      "log/col.log": wrongColLog,
      "log/rel.log": relPathLog,
      "log/op.log": wrongOpLog,
      "log/sec.log": secondaryArrowLog,
      "log/help.log": helpArrowLog,
    }
    const assigned = [
      mutantOk,
      mutantWrongMsg,
      mutantWrongLine,
      mutantWrongFile,
      mutantExtraText,
      mutantWrongCol,
      mutantRelPath,
      mutantWrongOp,
      mutantSecondaryArrow,
      mutantHelpArrow,
    ]
    const classified = classifyOutcomes(
      assigned,
      {
        outcomes: (
          [
            [mutantOk, "log/ok.log"],
            [mutantWrongMsg, "log/msg.log"],
            [mutantWrongLine, "log/line.log"],
            [mutantWrongFile, "log/file.log"],
            [mutantExtraText, "log/extra.log"],
            [mutantWrongCol, "log/col.log"],
            [mutantRelPath, "log/rel.log"],
            [mutantWrongOp, "log/op.log"],
            [mutantSecondaryArrow, "log/sec.log"],
            [mutantHelpArrow, "log/help.log"],
          ] as const
        ).map(([name, log_path]) => ({
          scenario: { Mutant: { name } },
          summary: "Unviable",
          log_path,
          phase_results: [{ phase: "Build", process_status: { Failure: CARGO_COMPILE_FAILED_CODE } }],
        })),
      },
      [writeFile, otherAllowed],
      path => logs[path] ?? null,
    )
    assert.deepEqual(classified.unviableIds, [mutantOk])
    assert.deepEqual(classified.unviableEvidence[0]!.errorCodes, [LET_CHAIN_OR_SYNTHETIC_CODE])
    assert.deepEqual(classified.infraErrorIds, [
      mutantWrongMsg,
      mutantWrongLine,
      mutantWrongFile,
      mutantExtraText,
      mutantWrongCol,
      mutantRelPath,
      mutantWrongOp,
      mutantSecondaryArrow,
      mutantHelpArrow,
    ])

    const rawFileInventory: Readonly<Record<string, readonly string[]>> = {
      ...fullRawFileInventory(),
      "crates/norn-cell/src/write.rs": [
        mutantOk,
        ...fullRawFileInventory()["crates/norn-cell/src/write.rs"]!.slice(1),
      ],
    }
    const buildManifestsFor = (
      override: (id: string) => {
        readonly logPath: string | null
        readonly errorCodes: readonly string[]
        readonly matchedFile: boolean
        readonly diagnosticExcerpt: string
      },
    ) => {
      const manifests: PublicShardManifest[] = MUTANT_SHARDS.map(shard => ({
        schemaVersion: PUBLIC_MANIFEST_SCHEMA_VERSION,
        shardId: shard.id,
        runner: shard.runner,
        commitSha: TEST_SHA,
        generatedAt: "2026-12-27T02:00:00Z",
        completed: true,
        deadlineExceeded: false,
        privateReport: testPrivateReportMeta(),
        slices: shard.slices.map(slice => {
          const target = targetById(slice.targetId)
          const discovered = filterTargetMutants(rawFileInventory[target.file]!, target)
          const assignedIds = selectShardIds(discovered, slice.shardIndex, slice.shardCount)
          const baseSlice = validPrivateSlice(slice.targetId, slice.shardIndex, slice.shardCount, discovered, assignedIds)
          if (shard.id !== "cell-write-0") return toPublicSliceManifest(baseSlice, target).publicSlice
          const id = baseSlice.caughtIds[0]!
          const mutated: SliceManifest = {
            ...baseSlice,
            caughtIds: baseSlice.caughtIds.slice(1),
            unviableIds: [id],
            unviableEvidence: [{ id, ...override(id) }],
            errors: [],
          }
          return toPublicSliceManifest(mutated, target).publicSlice
        }),
      }))
      return verifyRunManifests(manifests, {
        expectedCommitSha: TEST_SHA,
        expectedKeyFingerprint: TEST_KEY_FINGERPRINT,
        shardsResult: "success",
        verusResult: "success",
        rawFileInventory,
      })
    }

    assert.equal(
      buildManifestsFor(() => ({
        logPath: "log/let.log",
        errorCodes: [LET_CHAIN_OR_SYNTHETIC_CODE],
        matchedFile: true,
        diagnosticExcerpt: exactLetChainLog,
      })).ok,
      true,
    )

    for (const badEvidence of [
      {
        logPath: "log/let.log",
        errorCodes: [LET_CHAIN_OR_SYNTHETIC_CODE],
        matchedFile: false,
        diagnosticExcerpt: exactLetChainLog,
      },
      {
        logPath: null,
        errorCodes: [LET_CHAIN_OR_SYNTHETIC_CODE],
        matchedFile: true,
        diagnosticExcerpt: exactLetChainLog,
      },
      {
        logPath: "log/let.log",
        errorCodes: [LET_CHAIN_OR_SYNTHETIC_CODE],
        matchedFile: true,
        diagnosticExcerpt: [`error: ${LET_CHAIN_OR_ERROR_MESSAGE}`, "   --> crates/norn-cell/src/write.rs:510:13"].join("\n"),
      },
      {
        logPath: "log/let.log",
        errorCodes: [LET_CHAIN_OR_SYNTHETIC_CODE],
        matchedFile: true,
        diagnosticExcerpt: [`error: ${LET_CHAIN_OR_ERROR_MESSAGE}`, "   --> crates/norn-cell/src/write.rs:509:14"].join("\n"),
      },
      {
        logPath: "log/let.log",
        errorCodes: [LET_CHAIN_OR_SYNTHETIC_CODE],
        matchedFile: true,
        diagnosticExcerpt: [`error: ${LET_CHAIN_OR_ERROR_MESSAGE}`, "   --> src/write.rs:509:13"].join("\n"),
      },
      {
        logPath: "log/let.log",
        errorCodes: [LET_CHAIN_OR_SYNTHETIC_CODE],
        matchedFile: true,
        diagnosticExcerpt: [
          `error: ${LET_CHAIN_OR_ERROR_MESSAGE}`,
          "   --> crates/norn-cell/src/write.rs:999:1",
          "    |",
          "   --> crates/norn-cell/src/write.rs:509:13",
        ].join("\n"),
      },
      {
        logPath: "log/let.log",
        errorCodes: [LET_CHAIN_OR_SYNTHETIC_CODE],
        matchedFile: true,
        diagnosticExcerpt: [
          `error: ${LET_CHAIN_OR_ERROR_MESSAGE}`,
          "   --> crates/norn-kernel/src/cell_host.rs:10:1",
          "help: see also",
          "   --> crates/norn-cell/src/write.rs:509:13",
        ].join("\n"),
      },
      {
        logPath: "log/other.log",
        errorCodes: [LET_CHAIN_OR_SYNTHETIC_CODE],
        matchedFile: true,
        diagnosticExcerpt: ["error: expected expression, found `||`", "   --> crates/norn-cell/src/write.rs:509:13"].join("\n"),
      },
    ]) {
      assert.equal(buildManifestsFor(() => badEvidence).ok, false)
    }
  })

  test("zero-trust verifier proves 554 = 521 nextest + 30 Verus + 3 Verus-proved equivalent and rejects forged, missing, or inconsistent evidence", () => {
    const rawFileInventory = fullRawFileInventory()
    const valid = fullValidManifests(rawFileInventory)

    const merged = verifyRunManifests(valid, {
      expectedCommitSha: TEST_SHA,
      expectedKeyFingerprint: TEST_KEY_FINGERPRINT,
      shardsResult: "success",
      verusResult: "success",
      rawFileInventory,
    })
    assert.equal(merged.ok, true)
    assert.equal(merged.schemaVersion, PUBLIC_MANIFEST_SCHEMA_VERSION)
    assert.equal(merged.totalRawFileMutants, 554)
    assert.equal(merged.totalEquivalentMutants, 3)
    assert.equal(merged.totalEquivalentVerified, 3)
    assert.equal(merged.totalDiscovered, 551)
    assert.equal(merged.totalAssigned, 551)
    assert.equal(merged.totalViableTested, 551)
    assert.equal(merged.totalChecked, 551)
    assert.equal(merged.totalCaught, 521)
    assert.equal(merged.totalVerusKilled, 30)
    assert.equal(merged.totalUntested, 0)
    const md = renderCoverageMarkdown(merged)
    assert(md.includes("554 raw mutants (551 active, 3 proved equivalent [3 verified by Verus])"))
    assert(md.includes("viable tested 551: caught 521, Verus killed 30"))
    assert(md.includes(PRIVATE_REPORT_FILENAME))
    assert(!md.includes("Exact-Named Equivalent Mutants"))
    assert(!md.includes("Explicitly Declared Non-Reaching"))

    const verusTarget = targetById("kernel-timer-verus")
    const verusDiscovered = filterTargetMutants(rawFileInventory[verusTarget.file]!, verusTarget)
    const verusPriv = validPrivateSlice(verusTarget.id, 0, 1, verusDiscovered, verusDiscovered)
    const canonicalBounds = new Map<string, VerusLineBounds>()
    for (const ev of verusPriv.verusKillEvidence) {
      canonicalBounds.set(ev.id, { start: ev.allowedStartLine, end: ev.allowedEndLine })
    }

    const wrongVerusVersion = fullValidManifests(rawFileInventory).map(m =>
      m.shardId === "kernel-timer-verus"
        ? { ...m, slices: m.slices.map(s => ({ ...s, verusVersion: "Verus", publicErrorCodes: [] })) }
        : m,
    )
    assert.equal(
      verifyRunManifests(wrongVerusVersion, {
        expectedCommitSha: TEST_SHA,
        expectedKeyFingerprint: TEST_KEY_FINGERPRINT,
        shardsResult: "success",
        verusResult: "success",
        rawFileInventory,
      }).ok,
      false,
    )

    const missingVerusEvidence = validateSliceDetails(
      { ...verusPriv, verusKillEvidence: [] },
      verusTarget,
      EQUIVALENT_MUTANTS,
      canonicalBounds,
    )
    assert(missingVerusEvidence.publicErrors.length > 0)
    assert.equal(missingVerusEvidence.verusKillEvidenceValidCount, 0)

    const badEquivEvidence = validateSliceDetails(
      {
        ...verusPriv,
        equivalentEvidence: verusPriv.equivalentEvidence.map((ev, i) => (i === 0 ? { ...ev, verified: 17 } : ev)),
      },
      verusTarget,
      EQUIVALENT_MUTANTS,
      canonicalBounds,
    )
    assert(badEquivEvidence.publicErrors.length > 0)
    assert.equal(badEquivEvidence.equivalentEvidenceValidCount, 2)

    const widenedVerusBounds = validateSliceDetails(
      {
        ...verusPriv,
        verusKillEvidence: verusPriv.verusKillEvidence.map((ev, i) =>
          i === 0 ? { ...ev, allowedStartLine: 1, allowedEndLine: 300 } : ev,
        ),
      },
      verusTarget,
      EQUIVALENT_MUTANTS,
      canonicalBounds,
    )
    assert(widenedVerusBounds.publicErrors.length > 0)
    assert.equal(widenedVerusBounds.verusKillEvidenceValidCount, verusPriv.verusKilledIds.length - 1)

    const outboxTarget = targetById("kernel-outbox")
    const outboxDiscovered = filterTargetMutants(rawFileInventory[outboxTarget.file]!, outboxTarget)
    const outboxAssigned = selectShardIds(outboxDiscovered, 0, outboxTarget.shardCount)
    const outboxPriv = validPrivateSlice(outboxTarget.id, 0, outboxTarget.shardCount, outboxDiscovered, outboxAssigned)

    const unbackedUnviable = validateSliceDetails(
      {
        ...outboxPriv,
        caughtIds: outboxPriv.caughtIds.slice(1),
        unviableIds: [outboxPriv.caughtIds[0]!],
        unviableEvidence: [],
      },
      outboxTarget,
    )
    assert(unbackedUnviable.publicErrors.length > 0)
    assert.equal(unbackedUnviable.unviableEvidenceValidCount, 0)

    const forgedUnviableExcerpt = validateSliceDetails(
      {
        ...outboxPriv,
        caughtIds: outboxPriv.caughtIds.slice(1),
        unviableIds: [outboxPriv.caughtIds[0]!],
        unviableEvidence: [
          {
            id: outboxPriv.caughtIds[0]!,
            logPath: "log/m0.log",
            errorCodes: ["E0277"],
            matchedFile: true,
            diagnosticExcerpt: [
              "warning: unused variable: `x`",
              "   --> crates/norn-kernel/src/world/outbox.rs:10:5",
              "",
              "error[E0277]: bad",
              "   --> crates/norn-cell/src/write.rs:10:5",
            ].join("\n"),
          },
        ],
      },
      outboxTarget,
    )
    assert(forgedUnviableExcerpt.publicErrors.length > 0)
    assert.equal(forgedUnviableExcerpt.unviableEvidenceValidCount, 0)

    const backedUnviableSlice = toPublicSliceManifest(
      {
        ...outboxPriv,
        caughtIds: outboxPriv.caughtIds.slice(1),
        unviableIds: [outboxPriv.caughtIds[0]!],
        unviableEvidence: [
          {
            id: outboxPriv.caughtIds[0]!,
            logPath: "log/m0.log",
            errorCodes: ["E0277"],
            matchedFile: true,
            diagnosticExcerpt: [
              "error[E0277]: the trait bound `OutboxCommand: Default` is not satisfied",
              "   --> crates/norn-kernel/src/world/outbox.rs:142:5",
            ].join("\n"),
          },
        ],
      },
      outboxTarget,
    ).publicSlice
    const backedUnviable = fullValidManifests(rawFileInventory).map(m =>
      m.shardId === "kernel-outbox-0" ? { ...m, slices: [backedUnviableSlice] } : m,
    )
    const withUnviable = verifyRunManifests(backedUnviable, {
      expectedCommitSha: TEST_SHA,
      expectedKeyFingerprint: TEST_KEY_FINGERPRINT,
      shardsResult: "success",
      verusResult: "success",
      rawFileInventory,
    })
    assert.equal(withUnviable.ok, true)
    assert.equal(withUnviable.totalViableTested, 550)
    assert.equal(withUnviable.totalChecked, 551)
    assert.equal(withUnviable.totalUnviable, 1)

    const impossibleRequiredCaught = fullValidManifests(rawFileInventory).map(m =>
      m.shardId === "authz-read-token"
        ? {
            ...m,
            slices: m.slices.map(s =>
              s.targetId === "kernel-read-token"
                ? {
                    ...s,
                    caughtCount: 1,
                    unviableCount: s.assignedCount - 1,
                    unviableEvidenceValidCount: s.assignedCount - 1,
                    requiredCaughtOk: true,
                    publicErrorCodes: [],
                  }
                : s,
            ),
          }
        : m,
    )
    assert.equal(
      verifyRunManifests(impossibleRequiredCaught, {
        expectedCommitSha: TEST_SHA,
        expectedKeyFingerprint: TEST_KEY_FINGERPRINT,
        shardsResult: "success",
        verusResult: "success",
        rawFileInventory,
      }).ok,
      false,
    )

    const undefinedBaselineNextest = fullValidManifests(rawFileInventory).map(m =>
      m.shardId === "kernel-version"
        ? {
            ...m,
            slices: m.slices.map(s => ({
              ...s,
              baseline: { ...s.baseline, testSeconds: undefined as unknown as number },
              derivedTestTimeoutSeconds: null,
            })),
          }
        : m,
    )
    assert.equal(
      verifyRunManifests(undefinedBaselineNextest, {
        expectedCommitSha: TEST_SHA,
        expectedKeyFingerprint: TEST_KEY_FINGERPRINT,
        shardsResult: "success",
        verusResult: "success",
        rawFileInventory,
      }).ok,
      false,
    )

    const undefinedBaselineVerus = fullValidManifests(rawFileInventory).map(m =>
      m.shardId === "kernel-timer-verus"
        ? {
            ...m,
            slices: m.slices.map(s => ({
              ...s,
              baseline: { ...s.baseline, verusVerifiedCount: undefined as unknown as number },
            })),
          }
        : m,
    )
    assert.equal(
      verifyRunManifests(undefinedBaselineVerus, {
        expectedCommitSha: TEST_SHA,
        expectedKeyFingerprint: TEST_KEY_FINGERPRINT,
        shardsResult: "success",
        verusResult: "success",
        rawFileInventory,
      }).ok,
      false,
    )

    const extraShardField = fullValidManifests(rawFileInventory).map(m =>
      m.shardId === "kernel-version"
        ? ({ ...m, leakedField: "secret" } as unknown as PublicShardManifest)
        : m,
    )
    assert.equal(
      verifyRunManifests(extraShardField, {
        expectedCommitSha: TEST_SHA,
        expectedKeyFingerprint: TEST_KEY_FINGERPRINT,
        shardsResult: "success",
        verusResult: "success",
        rawFileInventory,
      }).ok,
      false,
    )

    const arbitraryErrorCode = fullValidManifests(rawFileInventory).map(m =>
      m.shardId === "kernel-version"
        ? {
            ...m,
            slices: m.slices.map(s => ({
              ...s,
              publicErrorCodes: ["CANARY_ARBITRARY_ERROR_999" as unknown as PublicSliceErrorCode],
            })),
          }
        : m,
    )
    const arbitraryResult = verifyRunManifests(arbitraryErrorCode, {
      expectedCommitSha: TEST_SHA,
      expectedKeyFingerprint: TEST_KEY_FINGERPRINT,
      shardsResult: "success",
      verusResult: "success",
      rawFileInventory,
    })
    assert.equal(arbitraryResult.ok, false)
    assert.equal(JSON.stringify(arbitraryResult).includes("CANARY_ARBITRARY_ERROR_999"), false)
    assert.equal(renderCoverageMarkdown(arbitraryResult).includes("CANARY_ARBITRARY_ERROR_999"), false)

    const malformedCanaryManifests = fullValidManifests(rawFileInventory).map(m =>
      m.shardId === "kernel-version"
        ? {
            ...m,
            slices: [
              null as unknown as PublicShardManifest["slices"][number],
              {
                ...m.slices[0]!,
                shardIndex: "CANARY_IDX\n::warning::INJECT" as unknown as number,
              },
              {
                ...m.slices[0]!,
                shardIndex: { toString: null, valueOf: null } as unknown as number,
              },
              {
                ...m.slices[0]!,
                shardIndex: 8675309,
                shardCount: 1,
              },
              {
                ...m.slices[0]!,
                targetId: "cell-outbox-generations",
                shardIndex: 5,
                shardCount: 6,
              },
              {
                ...m.slices[0]!,
                package: "CANARY_PKG_LEAK",
                caughtCount: "CANARY_COUNT_LEAK" as unknown as number,
                cargoMutantsVersion: { bad: "CANARY_VER_OBJ" } as unknown as string,
                baseline: { ...m.slices[0]!.baseline, summary: "CANARY_BASE_LEAK" as "Success" },
              },
            ],
          }
        : m,
    )
    const malformedResult = verifyRunManifests(malformedCanaryManifests, {
      expectedCommitSha: TEST_SHA,
      expectedKeyFingerprint: TEST_KEY_FINGERPRINT,
      shardsResult: "success",
      verusResult: "success",
      rawFileInventory,
    })
    assert.equal(malformedResult.ok, false)
    const malformedAll = `${JSON.stringify(malformedResult)}\n${renderCoverageMarkdown(malformedResult)}`
    for (const leak of [
      "CANARY_IDX",
      "::warning::INJECT",
      "8675309",
      "CANARY_PKG_LEAK",
      "CANARY_COUNT_LEAK",
      "CANARY_VER_OBJ",
      "CANARY_BASE_LEAK",
    ]) {
      assert.equal(malformedAll.includes(leak), false, `malformed shard leaked ${leak}`)
    }
    const malformedOutboxTarget = malformedResult.targets.find(t => t.targetId === "cell-outbox-generations")!
    assert.deepEqual(malformedOutboxTarget.shardsPresent, [0, 1, 2, 3, 4, 5])

    const canaryVersionTarget = targetById("kernel-read-token")
    const canaryVersionRawSlice: SliceManifest = {
      targetId: canaryVersionTarget.id,
      mode: "nextest",
      package: canaryVersionTarget.package,
      file: canaryVersionTarget.file,
      examineRegex: canaryVersionTarget.examineRegex,
      excludeRegexes: canaryVersionTarget.excludeRegexes,
      shardIndex: 0,
      shardCount: 1,
      sharding: "single",
      testPackages: canaryVersionTarget.testPackages,
      cargoFeatures: canaryVersionTarget.cargoFeatures,
      cargoTargets: canaryVersionTarget.cargoTargets,
      nextestProfile: NEXTEST_MUTANTS_PROFILE,
      nextestConfig: NEXTEST_MUTANTS_CONFIG_REL,
      nextestFilter: canaryVersionTarget.nextestFilter,
      reachingReason: canaryVersionTarget.reachingReason,
      excludedTests: canaryVersionTarget.excludedTests,
      timeoutMultiplier: canaryVersionTarget.timeoutMultiplier,
      minimumTestTimeoutSeconds: canaryVersionTarget.minimumTestTimeoutSeconds,
      buildTimeoutSeconds: canaryVersionTarget.buildTimeoutSeconds,
      discoveredIds: rawFileInventory[canaryVersionTarget.file]!,
      assignedIds: rawFileInventory[canaryVersionTarget.file]!,
      caughtIds: rawFileInventory[canaryVersionTarget.file]!,
      verusKilledIds: [],
      verusKillEvidence: [],
      equivalentVerifiedIds: [],
      equivalentEvidence: [],
      missedIds: [],
      timeoutIds: [],
      unviableIds: [],
      unviableEvidence: [],
      infraErrorIds: [],
      duplicateOutcomeIds: [],
      unknownOutcomeIds: [],
      untestedIds: [],
      baseline: {
        summary: "Success",
        buildSeconds: 1,
        testSeconds: 1,
        buildExitCode: 0,
        testExitCode: 0,
        verusVerifiedCount: null,
      },
      derivedTestTimeoutSeconds: 20,
      requiredCaught: [],
      workingTreeCleanAfter: true,
      deadlineExceeded: false,
      exitCode: 0,
      cargoMutantsVersion: "CANARY_CARGO",
      verusVersion: "CANARY_VERUS",
      errors: [],
    }
    const projectedCanaryVer = toPublicSliceManifest(canaryVersionRawSlice, canaryVersionTarget)
    assert.equal(projectedCanaryVer.publicSlice.cargoMutantsVersion, null)
    assert.equal(projectedCanaryVer.publicSlice.verusVersion, null)
    assert.equal(JSON.stringify(projectedCanaryVer.publicSlice).includes("CANARY_CARGO"), false)
    assert.equal(JSON.stringify(projectedCanaryVer.publicSlice).includes("CANARY_VERUS"), false)
    assert(
      validatePublicSliceAgainstRegistry(
        { ...projectedCanaryVer.publicSlice, cargoMutantsVersion: "CANARY_CARGO" },
        canaryVersionTarget,
      ).some(e => e.includes("invalid cargoMutantsVersion")),
    )
    assert(
      validatePublicSliceAgainstRegistry(
        { ...projectedCanaryVer.publicSlice, verusVersion: "CANARY_VERUS" },
        canaryVersionTarget,
      ).some(e => e.includes("invalid verusVersion")),
    )
    assert.equal(
      toPublicSliceManifest({ ...canaryVersionRawSlice, cargoMutantsVersion: CARGO_MUTANTS_VERSION }, canaryVersionTarget)
        .publicSlice.cargoMutantsVersion,
      CARGO_MUTANTS_VERSION,
    )

    const validForPrior = verifyRunManifests(valid, {
      expectedCommitSha: TEST_SHA,
      expectedKeyFingerprint: TEST_KEY_FINGERPRINT,
      planResult: "success",
      shardsResult: "success",
      verusResult: "success",
      rawFileInventory,
    })
    const poisonedPrior = { ...validForPrior, commitShas: ["CANARY_HIST_LEAK"] }
    assert.equal(parsePriorManifest(poisonedPrior), null)
    assert.deepEqual(extractCompletedBuckets(poisonedPrior, targetById(ROTATED_TARGET_ID).shardCount), [])
    const withPoisonedPrior = verifyRunManifests(valid, {
      expectedCommitSha: TEST_SHA,
      expectedKeyFingerprint: TEST_KEY_FINGERPRINT,
      planResult: "success",
      shardsResult: "success",
      verusResult: "success",
      rawFileInventory,
      priorManifests: [poisonedPrior],
    })
    const poisonedPriorOut = `${JSON.stringify(withPoisonedPrior)}\n${renderCoverageMarkdown(withPoisonedPrior)}`
    assert.equal(poisonedPriorOut.includes("CANARY_HIST"), false)

    const tamperedUnviableCount = fullValidManifests(rawFileInventory).map(m =>
      m.shardId === "kernel-outbox-0"
        ? {
            ...m,
            slices: m.slices.map(s => ({
              ...s,
              caughtCount: s.caughtCount - 1,
              unviableCount: 1,
              unviableEvidenceValidCount: 0,
              publicErrorCodes: [],
            })),
          }
        : m,
    )
    assert.equal(
      verifyRunManifests(tamperedUnviableCount, {
        expectedCommitSha: TEST_SHA,
        expectedKeyFingerprint: TEST_KEY_FINGERPRINT,
        shardsResult: "success",
        verusResult: "success",
        rawFileInventory,
      }).ok,
      false,
    )

    assert.equal(
      verifyRunManifests(valid, {
        expectedCommitSha: TEST_SHA,
        expectedKeyFingerprint: "c".repeat(64),
        shardsResult: "success",
        verusResult: "success",
        rawFileInventory,
      }).ok,
      false,
    )

    assert.equal(
      verifyRunManifests(valid, {
        expectedCommitSha: TEST_SHA,
        expectedKeyFingerprint: TEST_KEY_FINGERPRINT,
        privateReportErrorsByShard: new Map([["cell-write-0", "missing encrypted private report private-report.enc.json"]]),
        shardsResult: "success",
        verusResult: "success",
        rawFileInventory,
      }).ok,
      false,
    )

    const failedMatrix = verifyRunManifests(valid, {
      expectedCommitSha: TEST_SHA,
      expectedKeyFingerprint: TEST_KEY_FINGERPRINT,
      shardsResult: "failure",
      verusResult: "success",
      rawFileInventory,
    })
    assert.equal(failedMatrix.ok, false)
    assert(failedMatrix.errors.some(e => e.includes("mutants-shard matrix job ended 'failure'")))

    const failedVerus = verifyRunManifests(valid, {
      expectedCommitSha: TEST_SHA,
      expectedKeyFingerprint: TEST_KEY_FINGERPRINT,
      shardsResult: "success",
      verusResult: "failure",
      rawFileInventory,
    })
    assert.equal(failedVerus.ok, false)
    assert(failedVerus.errors.some(e => e.includes("mutants-verus job ended 'failure'")))

    const missingShard = verifyRunManifests(
      valid.filter(m => m.shardId !== "cell-write-21"),
      {
        expectedCommitSha: TEST_SHA,
        expectedKeyFingerprint: TEST_KEY_FINGERPRINT,
        shardsResult: "success",
        verusResult: "success",
        rawFileInventory,
      },
    )
    assert.equal(missingShard.ok, false)
    assert.equal(missingShard.totalUntested, 14)
    assert.equal(missingShard.totalChecked, 537)

    const unaccountedMutant = {
      ...rawFileInventory,
      "crates/norn-kernel/src/timer_schedule.rs": [
        ...TIMER_RAW_MUTANTS,
        "crates/norn-kernel/src/timer_schedule.rs:310:5: replace new_fn -> u64 with 0",
      ],
    }
    const unaccounted = verifyRunManifests(valid, {
      expectedCommitSha: TEST_SHA,
      expectedKeyFingerprint: TEST_KEY_FINGERPRINT,
      shardsResult: "success",
      verusResult: "success",
      rawFileInventory: unaccountedMutant,
    })
    assert.equal(unaccounted.ok, false)
    assert(unaccounted.errors.some(e => e.includes("neither assigned to a target nor declared equivalent")))

    const singleUntested = fullValidManifests(rawFileInventory).map(m =>
      m.shardId === "cell-write-0"
        ? {
            ...m,
            slices: m.slices.map(s => ({
              ...s,
              caughtCount: s.caughtCount - 1,
              untestedCount: 1,
              publicErrorCodes: [],
            })),
          }
        : m,
    )
    const withUntested = verifyRunManifests(singleUntested, {
      expectedCommitSha: TEST_SHA,
      expectedKeyFingerprint: TEST_KEY_FINGERPRINT,
      shardsResult: "success",
      verusResult: "success",
      rawFileInventory,
    })
    assert.equal(withUntested.ok, false)
    assert.equal(withUntested.totalUntested, 1)
    assert.equal(withUntested.totalChecked, 550)
    assert.equal(withUntested.targets.find(t => t.targetId === "cell-write")!.ok, false)
    assert(withUntested.errors.some(e => e.includes("1 assigned mutant(s) were not tested")))

    const bucket0Plan = planMutantsMatrix({ mode: "0", nowMs: Date.UTC(2026, 11, 27) })
    const bucket0Expected = new Set(bucket0Plan.expectedShards)
    const bucket0Manifests = valid.filter(m => bucket0Expected.has(m.shardId))
    const rotatedDay = rotationDayUtc(Date.UTC(2026, 11, 27, 21, 0, 0))
    const rotated = verifyRunManifests(bucket0Manifests, {
      expectedCommitSha: TEST_SHA,
      expectedKeyFingerprint: TEST_KEY_FINGERPRINT,
      planResult: "success",
      shardsResult: "success",
      verusResult: "success",
      writeBucket: 0,
      epochDay: rotatedDay,
      rawFileInventory,
    })
    assert.equal(rotated.ok, true)
    assert.equal(rotated.rotation.partialNight, true)
    assert.equal(rotated.rotation.writeBucket, 0)
    assert.equal(rotated.shardsDeferred.length, 16)
    assert.equal(rotated.bucketCoverage[0]!.stale, false)
    assert.equal(rotated.bucketCoverage[1]!.stale, true)
    const rotatedMd = renderCoverageMarkdown(rotated)
    assert(rotatedMd.includes("partial night"))
    assert(rotatedMd.includes("### Deferred Shards (Not Tested Tonight)"))
    assert(rotatedMd.includes("`cell-write-1`"))
    assert(rotatedMd.includes("Rotation Coverage (4-Night Cycle)"))
    assert(rotatedMd.includes("UNCOVERED"))

    const unavailableHistory = verifyRunManifests(bucket0Manifests, {
      expectedCommitSha: TEST_SHA,
      expectedKeyFingerprint: TEST_KEY_FINGERPRINT,
      planResult: "success",
      shardsResult: "success",
      verusResult: "success",
      writeBucket: 0,
      epochDay: rotatedDay,
      historyStatus: "unavailable",
      rawFileInventory,
    })
    assert.equal(unavailableHistory.ok, true)
    const unavailableMd = renderCoverageMarkdown(unavailableHistory)
    assert(unavailableMd.includes("HISTORY UNAVAILABLE"))
    assert(unavailableMd.includes("could not be fetched"))

    const rotatedMissing = verifyRunManifests(
      bucket0Manifests.filter(m => m.shardId !== "cell-write-0"),
      {
        expectedCommitSha: TEST_SHA,
        expectedKeyFingerprint: TEST_KEY_FINGERPRINT,
        planResult: "success",
        shardsResult: "success",
        verusResult: "success",
        writeBucket: 0,
        epochDay: rotatedDay,
        rawFileInventory,
      },
    )
    assert.equal(rotatedMissing.ok, false)
    assert(rotatedMissing.errors.some(e => e.includes("missing shard manifest: cell-write-0")))

    const bucket0WithSurvivor = bucket0Manifests.map(m =>
      m.shardId === "cell-write-0"
        ? {
            ...m,
            slices: m.slices.map(s => ({
              ...s,
              caughtCount: s.caughtCount - 1,
              missedCount: 1,
              exitCode: 2,
              publicErrorCodes: ["survived_mutants"] as const,
            })),
          }
        : m,
    )
    const rotatedSurvived = verifyRunManifests(bucket0WithSurvivor, {
      expectedCommitSha: TEST_SHA,
      expectedKeyFingerprint: TEST_KEY_FINGERPRINT,
      planResult: "success",
      shardsResult: "failure",
      verusResult: "failure",
      writeBucket: 0,
      epochDay: rotatedDay,
      rawFileInventory,
    })
    assert.equal(rotatedSurvived.ok, false)
    const survivedWriteSummary = rotatedSurvived.targets.find(t => t.targetId === "cell-write")!
    assert.equal(survivedWriteSummary.fullyTested, true)
    assert.equal(survivedWriteSummary.ok, false)
    assert.equal(rotatedSurvived.bucketCoverage[0]!.stale, false)
    assert.equal(rotatedSurvived.bucketCoverage[0]!.lastCompleteDateUtc, epochDayToIsoDate(rotatedDay))
    assert.equal(rotatedSurvived.bucketCoverage[0]!.lastCompleteCommitSha, TEST_SHA)
    assert.equal(rotatedSurvived.bucketCoverage[0]!.lastCompletePassed, false)
    const rotatedSurvivedMd = renderCoverageMarkdown(rotatedSurvived)
    assert(rotatedSurvivedMd.includes("tested (not passed)"))
    assert(rotatedSurvivedMd.includes("| yes | fail |"))
    assert.equal(rotatedSurvived.bucketCoverage[1]!.lastCompleteDateUtc, null)

    const bucket0WithUntested = bucket0Manifests.map(m =>
      m.shardId === "cell-write-0"
        ? {
            ...m,
            slices: m.slices.map(s => ({
              ...s,
              caughtCount: s.caughtCount - 1,
              untestedCount: 1,
              exitCode: 1,
              publicErrorCodes: ["untested_mutants"] as const,
            })),
          }
        : m,
    )
    const rotatedUntested = verifyRunManifests(bucket0WithUntested, {
      expectedCommitSha: TEST_SHA,
      expectedKeyFingerprint: TEST_KEY_FINGERPRINT,
      planResult: "success",
      shardsResult: "failure",
      verusResult: "success",
      writeBucket: 0,
      epochDay: rotatedDay,
      rawFileInventory,
    })
    assert.equal(rotatedUntested.ok, false)
    const untestedWriteSummary = rotatedUntested.targets.find(t => t.targetId === "cell-write")!
    assert.equal(untestedWriteSummary.fullyTested, false)
    assert.equal(untestedWriteSummary.ok, false)
    assert.equal(rotatedUntested.bucketCoverage[0]!.stale, true)
    assert.equal(rotatedUntested.bucketCoverage[0]!.lastCompleteDateUtc, null)
    assert.equal(rotatedUntested.bucketCoverage[0]!.lastCompletePassed, null)
    const rotatedUntestedMd = renderCoverageMarkdown(rotatedUntested)
    assert(rotatedUntestedMd.includes("| no | fail |"))

    const missedWithoutPhases = classifyOutcomes(
      ["crates/norn-cell/src/write.rs:10:5: replace f -> bool with true"],
      {
        outcomes: [
          {
            scenario: { Mutant: { name: "crates/norn-cell/src/write.rs:10:5: replace f -> bool with true" } },
            summary: "MissedMutant",
            phase_results: [{ phase: "Build", process_status: "Success" }],
          },
        ],
      },
      ["crates/norn-cell/src/write.rs"],
    )
    assert.deepEqual(missedWithoutPhases.missedIds, [])
    assert.equal(missedWithoutPhases.infraErrorIds.length, 1)

    const duplicateTestPhases = classifyOutcomes(
      ["crates/norn-cell/src/write.rs:10:5: replace f -> bool with true"],
      {
        outcomes: [
          {
            scenario: { Mutant: { name: "crates/norn-cell/src/write.rs:10:5: replace f -> bool with true" } },
            summary: "MissedMutant",
            phase_results: [
              { phase: "Build", process_status: "Success" },
              { phase: "Test", process_status: "Success" },
              { phase: "Test", process_status: { Failure: 100 } },
            ],
          },
        ],
      },
      ["crates/norn-cell/src/write.rs"],
    )
    assert.deepEqual(duplicateTestPhases.missedIds, [])
    assert.equal(duplicateTestPhases.infraErrorIds.length, 1)

    const malformedPhaseEntry = classifyOutcomes(
      ["crates/norn-cell/src/write.rs:10:5: replace f -> bool with true"],
      {
        outcomes: [
          {
            scenario: { Mutant: { name: "crates/norn-cell/src/write.rs:10:5: replace f -> bool with true" } },
            summary: "CaughtMutant",
            phase_results: [
              { phase: "Build", process_status: "Success" },
              null as unknown as { readonly phase: string },
              { phase: "Test", process_status: { Failure: NEXTEST_TEST_RUN_FAILED_CODE } },
            ],
          },
        ],
      },
      ["crates/norn-cell/src/write.rs"],
    )
    assert.deepEqual(malformedPhaseEntry.caughtIds, [])
    assert.equal(malformedPhaseEntry.infraErrorIds.length, 1)
    assert.equal(
      parseOutcomesJson({
        outcomes: [
          {
            scenario: { Mutant: { name: "m1" } },
            summary: "CaughtMutant",
            phase_results: [{ phase: "Build", process_status: "Success" }, null],
          },
        ],
      }),
      null,
    )

    const bucket0SurvivorExit0 = bucket0Manifests.map(m =>
      m.shardId === "cell-write-0"
        ? {
            ...m,
            slices: m.slices.map(s => ({
              ...s,
              caughtCount: s.caughtCount - 1,
              missedCount: 1,
              exitCode: 0,
              publicErrorCodes: ["survived_mutants"] as const,
            })),
          }
        : m,
    )
    const withExit0Survivor = verifyRunManifests(bucket0SurvivorExit0, {
      expectedCommitSha: TEST_SHA,
      expectedKeyFingerprint: TEST_KEY_FINGERPRINT,
      planResult: "success",
      shardsResult: "failure",
      verusResult: "success",
      writeBucket: 0,
      epochDay: rotatedDay,
      rawFileInventory,
    })
    assert.equal(withExit0Survivor.targets.find(t => t.targetId === "cell-write")!.fullyTested, false)
    assert.equal(withExit0Survivor.bucketCoverage[0]!.lastCompleteDateUtc, null)

    const bucket0SurvivorMissingCode = bucket0Manifests.map(m =>
      m.shardId === "cell-write-0"
        ? {
            ...m,
            slices: m.slices.map(s => ({
              ...s,
              caughtCount: s.caughtCount - 1,
              missedCount: 1,
              exitCode: 2,
              publicErrorCodes: [] as const,
            })),
          }
        : m,
    )
    const withMissingCodeSurvivor = verifyRunManifests(bucket0SurvivorMissingCode, {
      expectedCommitSha: TEST_SHA,
      expectedKeyFingerprint: TEST_KEY_FINGERPRINT,
      planResult: "success",
      shardsResult: "failure",
      verusResult: "success",
      writeBucket: 0,
      epochDay: rotatedDay,
      rawFileInventory,
    })
    assert.equal(withMissingCodeSurvivor.targets.find(t => t.targetId === "cell-write")!.fullyTested, false)
    assert.equal(withMissingCodeSurvivor.bucketCoverage[0]!.lastCompleteDateUtc, null)

    const validWrite0 = bucket0Manifests.find(m => m.shardId === "cell-write-0")!
    const malformedDupBucket0 = [
      ...bucket0Manifests,
      { ...validWrite0, unexpectedExtraField: true } as unknown as PublicShardManifest,
    ]
    const withMalformedDup = verifyRunManifests(malformedDupBucket0, {
      expectedCommitSha: TEST_SHA,
      expectedKeyFingerprint: TEST_KEY_FINGERPRINT,
      planResult: "success",
      shardsResult: "success",
      verusResult: "success",
      writeBucket: 0,
      epochDay: rotatedDay,
      rawFileInventory,
    })
    assert.equal(withMalformedDup.targets.find(t => t.targetId === "cell-write")!.fullyTested, false)
    assert.equal(withMalformedDup.bucketCoverage[0]!.lastCompleteDateUtc, null)

    const writeTargetSpec = targetById("cell-write")
    const writeDiscovered = rawFileInventory[writeTargetSpec.file]!
    const wrongShardIds = selectShardIds(writeDiscovered, 1, writeTargetSpec.shardCount)
    const rightShardIds = selectShardIds(writeDiscovered, 0, writeTargetSpec.shardCount)
    const wrongAssignedWithSurvivor: SliceManifest = {
      targetId: writeTargetSpec.id,
      mode: "nextest",
      package: writeTargetSpec.package,
      file: writeTargetSpec.file,
      examineRegex: writeTargetSpec.examineRegex,
      excludeRegexes: writeTargetSpec.excludeRegexes,
      shardIndex: 0,
      shardCount: writeTargetSpec.shardCount,
      sharding: SHARDING_STRATEGY,
      testPackages: writeTargetSpec.testPackages,
      cargoFeatures: writeTargetSpec.cargoFeatures,
      cargoTargets: writeTargetSpec.cargoTargets,
      nextestProfile: NEXTEST_MUTANTS_PROFILE,
      nextestConfig: NEXTEST_MUTANTS_CONFIG_REL,
      nextestFilter: writeTargetSpec.nextestFilter,
      reachingReason: writeTargetSpec.reachingReason,
      excludedTests: writeTargetSpec.excludedTests,
      timeoutMultiplier: writeTargetSpec.timeoutMultiplier,
      minimumTestTimeoutSeconds: writeTargetSpec.minimumTestTimeoutSeconds,
      buildTimeoutSeconds: writeTargetSpec.buildTimeoutSeconds,
      discoveredIds: writeDiscovered,
      assignedIds: wrongShardIds.slice(0, rightShardIds.length),
      caughtIds: wrongShardIds.slice(1, rightShardIds.length),
      verusKilledIds: [],
      verusKillEvidence: [],
      equivalentVerifiedIds: [],
      equivalentEvidence: [],
      missedIds: [wrongShardIds[0]!],
      timeoutIds: [],
      unviableIds: [],
      unviableEvidence: [],
      infraErrorIds: [],
      duplicateOutcomeIds: [],
      unknownOutcomeIds: [],
      untestedIds: [],
      baseline: {
        summary: "Success",
        buildSeconds: 1,
        testSeconds: 1,
        buildExitCode: 0,
        testExitCode: 0,
        verusVerifiedCount: null,
      },
      derivedTestTimeoutSeconds: 20,
      requiredCaught: [],
      workingTreeCleanAfter: true,
      deadlineExceeded: false,
      exitCode: 2,
      cargoMutantsVersion: CARGO_MUTANTS_VERSION,
      verusVersion: null,
      errors: [],
    }
    const projectedWrongAssigned = toPublicSliceManifest(wrongAssignedWithSurvivor, writeTargetSpec)
    assert(projectedWrongAssigned.publicSlice.publicErrorCodes.includes("count_invariant_failed"))
    assert(projectedWrongAssigned.publicSlice.publicErrorCodes.includes("survived_mutants"))
    const wrongAssignedVerified = verifyRunManifests(
      bucket0Manifests.map(m =>
        m.shardId === "cell-write-0" ? { ...m, slices: [projectedWrongAssigned.publicSlice] } : m,
      ),
      {
        expectedCommitSha: TEST_SHA,
        expectedKeyFingerprint: TEST_KEY_FINGERPRINT,
        planResult: "success",
        shardsResult: "failure",
        verusResult: "success",
        writeBucket: 0,
        epochDay: rotatedDay,
        rawFileInventory,
      },
    )
    assert.equal(wrongAssignedVerified.targets.find(t => t.targetId === "cell-write")!.fullyTested, false)
    assert.equal(wrongAssignedVerified.bucketCoverage[0]!.lastCompleteDateUtc, null)
  })

  test("encrypted private reports enforce >=3072-bit RSA, canonical base64, exact artifact allowlist, decrypt CI guard, and subprocess fail-closed behavior", async () => {
    const keyA = await generateTestRsaKeypair(3072)
    const keyB = await generateTestRsaKeypair(3072)
    const weakKey = await generateTestRsaKeypair(2048)

    const parsedA = await parseSpkiPublicKeyPem(keyA.publicPem)
    assert.equal(parsedA.keyFingerprint, keyA.keyFingerprint)
    assert.equal(parsedA.modulusBits, 3072)
    assert.equal(parsedA.modulusBytes, 384)
    await assert.rejects(() => parseSpkiPublicKeyPem(weakKey.publicPem), /minimum 3072 bits/)
    await assert.rejects(() => parseSpkiPublicKeyPem("not-a-pem"), /invalid PEM framing/)

    const canaries = [
      "CANARY_SURVIVOR_FN_9481",
      "crates/norn-cell/src/write.rs:9481:77: replace canary_secret_op with false",
      "CANARY_TIMEOUT_DIFF_7712",
      "CANARY_VERUS_EXCERPT_5519",
    ] as const
    const payload: PrivateShardReport = {
      schemaVersion: PUBLIC_MANIFEST_SCHEMA_VERSION,
      shardId: "cell-write-0",
      runner: "nextest",
      commitSha: TEST_SHA,
      generatedAt: "2026-12-27T02:00:00Z",
      completed: true,
      deadlineExceeded: false,
      slices: [
        {
          slice: {
            ...validPrivateSlice("cell-write", 0, 22, [canaries[1]], [canaries[1]]),
            caughtIds: [],
            missedIds: [canaries[1]],
          },
          privateErrors: [`survivor in ${canaries[0]}`, `excerpt ${canaries[3]}`],
          cargoMutantsLogExcerpt: `MISSED ${canaries[1]} (${canaries[2]})`,
        },
      ],
    }
    const aad = `${ENCRYPTED_REPORT_FORMAT}:cell-write-0:${TEST_SHA}`
    const encrypted = await encryptPrivateReport(payload, keyA.publicPem, aad)
    for (const canary of canaries) {
      assert.equal(encrypted.json.includes(canary), false, `ciphertext leaked canary ${canary}`)
    }
    const meta: PrivateReportMetadata = {
      filename: PRIVATE_REPORT_FILENAME,
      format: encrypted.envelope.format,
      alg: encrypted.envelope.alg,
      keyFingerprint: encrypted.envelope.keyFingerprint,
      sha256: encrypted.sha256,
      bytes: encrypted.bytes,
    }
    assert.equal(
      validateEncryptedReportEnvelope(encrypted.envelope, meta, keyA.keyFingerprint, aad, keyA.modulusBytes),
      null,
    )
    assert.notEqual(
      validateEncryptedReportEnvelope(encrypted.envelope, meta, keyB.keyFingerprint, aad, keyA.modulusBytes),
      null,
    )
    assert.notEqual(
      validateEncryptedReportEnvelope(encrypted.envelope, meta, keyA.keyFingerprint, aad, 512),
      null,
    )
    assert.notEqual(
      validateEncryptedReportEnvelope({ ...encrypted.envelope, extraField: "leak" }, meta, keyA.keyFingerprint, aad),
      null,
    )
    assert.notEqual(
      validateEncryptedReportEnvelope(
        encrypted.envelope,
        meta,
        keyA.keyFingerprint,
        `${ENCRYPTED_REPORT_FORMAT}:cell-write-1:${TEST_SHA}`,
      ),
      null,
    )
    assert.notEqual(
      validateEncryptedReportEnvelope({ ...encrypted.envelope, ciphertext: "AAAAAAAAAAAAAAAAAAAAAB==" }, meta),
      null,
    )
    assert.notEqual(
      validateEncryptedReportEnvelope({ ...encrypted.envelope, iv: Buffer.from("short").toString("base64") }, meta),
      null,
    )

    const decrypted = await decryptPrivateReport(encrypted.envelope, keyA.privatePem)
    assert.deepEqual(decrypted, payload)
    await assert.rejects(() => decryptPrivateReport(encrypted.envelope, keyB.privatePem))
    const tamperedCiphertext: EncryptedReportEnvelope = {
      ...encrypted.envelope,
      ciphertext: Buffer.from(
        Buffer.from(encrypted.envelope.ciphertext, "base64").map((b, i) => (i === 0 ? b ^ 0xff : b)),
      ).toString("base64"),
    }
    await assert.rejects(() => decryptPrivateReport(tamperedCiphertext, keyA.privatePem))
    await assert.rejects(() => decryptPrivateReport({ ...encrypted.envelope, aad: `${aad}:tampered` }, keyA.privatePem))

    const tmpDir = mkdtempSync(join(tmpdir(), "norn-mutants-fail-closed-"))
    try {
      const cliScript = join(REPO, "scripts/ci/mutants.ts")
      const cleanProcEnv = sanitizeCargoMutantsEnv({ PATH: process.env.PATH ?? "/usr/bin" })

      const outMissing = join(tmpDir, "out-missing")
      const missingProc = await Effect.runPromise(
        runCaptureExact(
          [process.execPath, cliScript, "run", "kernel-version", "--out", outMissing, "--public-key", join(tmpDir, "missing.pem")],
          REPO,
          cleanProcEnv,
        ),
      )
      assert.equal(missingProc.exitCode, 1)
      assert(missingProc.stdout.includes("public key is missing"))
      assert.equal(isRegularFile(join(outMissing, "manifest.json")), false)

      const badKeyPath = join(tmpDir, "bad.pem")
      writeFileSync(badKeyPath, "not a valid public key\n", "utf8")
      const outInvalid = join(tmpDir, "out-invalid")
      const invalidProc = await Effect.runPromise(
        runCaptureExact(
          [process.execPath, cliScript, "run", "kernel-version", "--out", outInvalid, "--public-key", badKeyPath],
          REPO,
          cleanProcEnv,
        ),
      )
      assert.equal(invalidProc.exitCode, 1)
      assert(invalidProc.stdout.includes("public key is invalid"))
      assert.equal(isRegularFile(join(outInvalid, "manifest.json")), false)

      const weakKeyPath = join(tmpDir, "weak-2048.pem")
      writeFileSync(weakKeyPath, weakKey.publicPem, "utf8")
      const outWeak = join(tmpDir, "out-weak")
      const weakProc = await Effect.runPromise(
        runCaptureExact(
          [process.execPath, cliScript, "run", "kernel-version", "--out", outWeak, "--public-key", weakKeyPath],
          REPO,
          cleanProcEnv,
        ),
      )
      assert.equal(weakProc.exitCode, 1)
      assert(weakProc.stdout.includes("public key is invalid"))
      assert.deepEqual(
        readdirSync(tmpDir).filter(name => name.startsWith("out-")),
        [],
      )

      const encFile = join(tmpDir, PRIVATE_REPORT_FILENAME)
      const privKeyPath = join(tmpDir, "priv.pem")
      const pubKeyPath = join(tmpDir, "pub.pem")
      writeFileSync(encFile, encrypted.json, "utf8")
      writeFileSync(privKeyPath, keyA.privatePem, "utf8")
      writeFileSync(pubKeyPath, keyA.publicPem, "utf8")

      const ciDecryptProc = await Effect.runPromise(
        runCaptureExact(
          [process.execPath, cliScript, "decrypt", "--in", encFile, "--key", privKeyPath],
          REPO,
          { ...cleanProcEnv, GITHUB_ACTIONS: "true" },
        ),
      )
      assert.equal(ciDecryptProc.exitCode, 1)
      for (const canary of canaries) {
        assert.equal(ciDecryptProc.stdout.includes(canary), false)
        assert.equal(ciDecryptProc.stderr.includes(canary), false)
      }

      const localDecryptProc = await Effect.runPromise(
        runCaptureExact(
          [process.execPath, cliScript, "decrypt", "--in", encFile, "--key", privKeyPath],
          REPO,
          cleanProcEnv,
        ),
      )
      assert.equal(localDecryptProc.exitCode, 0)
      assert.deepEqual(JSON.parse(localDecryptProc.stdout), payload)

      const missingIdentityEnc = await encryptPrivateReport({ only: "data" }, keyA.publicPem, aad)
      const missingIdentityPath = join(tmpDir, "missing-identity.enc.json")
      writeFileSync(missingIdentityPath, missingIdentityEnc.json, "utf8")
      const missingIdentityProc = await Effect.runPromise(
        runCaptureExact(
          [process.execPath, cliScript, "decrypt", "--in", missingIdentityPath, "--key", privKeyPath],
          REPO,
          cleanProcEnv,
        ),
      )
      assert.equal(missingIdentityProc.exitCode, 1)
      assert.equal(missingIdentityProc.stdout.includes("only"), false)

      const shardsDir = join(tmpDir, "shards")
      const shardDir = join(shardsDir, "mutants-shard-cell-write-0")
      mkdirSync(shardDir, { recursive: true })
      const validShard0 = fullValidManifests(fullRawFileInventory(), keyA.keyFingerprint).find(
        m => m.shardId === "cell-write-0",
      )!
      writeFileSync(
        join(shardDir, "manifest.json"),
        JSON.stringify({ ...validShard0, privateReport: meta }),
        "utf8",
      )
      writeFileSync(join(shardDir, PRIVATE_REPORT_FILENAME), encrypted.json, "utf8")
      writeFileSync(join(shardDir, "extra-unallowed.txt"), "CANARY_EXTRA_FILE", "utf8")
      const verifyOut = join(tmpDir, "merged.json")
      const verifySummary = join(tmpDir, "summary.md")
      const verifyProc = await Effect.runPromise(
        runCaptureExact(
          [
            process.execPath,
            cliScript,
            "verify",
            "--dir",
            shardsDir,
            "--out",
            verifyOut,
            "--summary",
            verifySummary,
            "--expected-sha",
            TEST_SHA,
            "--public-key",
            pubKeyPath,
          ],
          REPO,
          cleanProcEnv,
        ),
      )
      assert.equal(verifyProc.exitCode, 1)
      const mergedVerify = JSON.parse(readFileSync(verifyOut, "utf8")) as RunCoverageManifest
      assert(mergedVerify.errors.some(e => e.includes("unexpected file(s)")))
      assert.equal(JSON.stringify(mergedVerify).includes("CANARY_EXTRA_FILE"), false)

      const badShaDir = join(tmpDir, "shards-bad-sha")
      const badShaShardDir = join(badShaDir, "mutants-shard-cell-write-0")
      mkdirSync(badShaShardDir, { recursive: true })
      writeFileSync(
        join(badShaShardDir, "manifest.json"),
        JSON.stringify({ ...validShard0, commitSha: { toString: null }, privateReport: meta }),
        "utf8",
      )
      writeFileSync(join(badShaShardDir, PRIVATE_REPORT_FILENAME), encrypted.json, "utf8")
      const badShaOut = join(tmpDir, "merged-bad-sha.json")
      const badShaSummary = join(tmpDir, "summary-bad-sha.md")
      const badShaProc = await Effect.runPromise(
        runCaptureExact(
          [
            process.execPath,
            cliScript,
            "verify",
            "--dir",
            badShaDir,
            "--out",
            badShaOut,
            "--summary",
            badShaSummary,
            "--expected-sha",
            TEST_SHA,
            "--public-key",
            pubKeyPath,
          ],
          REPO,
          cleanProcEnv,
        ),
      )
      assert.equal(badShaProc.exitCode, 1)
      const mergedBadSha = JSON.parse(readFileSync(badShaOut, "utf8")) as RunCoverageManifest
      assert(mergedBadSha.errors.some(e => e.includes("invalid commitSha")))

      assert.equal(parseOutcomesJson(null), null)
      assert.equal(parseOutcomesJson({}), null)
      assert.equal(parseOutcomesJson({ outcomes: ["bad"] }), null)
      assert.equal(parseOutcomesJson({ outcomes: [{}] }), null)
      assert.equal(
        parseOutcomesJson({
          outcomes: [
            { scenario: { Mutant: { name: "x" } }, summary: "CaughtMutant" },
            {},
          ],
        }),
        null,
      )
      assert.notEqual(parseOutcomesJson({ outcomes: [] }), null)
      assert.notEqual(parseOutcomesJson({ outcomes: [{ scenario: "Baseline", summary: "Success" }] }), null)

      for (const stubMode of ["missing", "empty_obj", "malformed_entry"] as const) {
        const repoDir = join(tmpDir, `stub-repo-${stubMode}`)
        const binDir = join(tmpDir, `stub-bin-${stubMode}`)
        const runOutDir = join(tmpDir, `stub-out-${stubMode}`)
        const traceFile = join(tmpDir, `stub-trace-${stubMode}.log`)
        mkdirSync(join(repoDir, "scripts/ci"), { recursive: true })
        mkdirSync(join(repoDir, "crates/norn-kernel/src"), { recursive: true })
        mkdirSync(join(repoDir, "crates/norn-authz/src"), { recursive: true })
        mkdirSync(binDir, { recursive: true })
        writeFileSync(join(repoDir, NEXTEST_MUTANTS_CONFIG_REL), "[profile.mutants]\n", "utf8")
        writeFileSync(join(repoDir, "crates/norn-kernel/src/read_token_check.rs"), "pub fn a() -> bool { true }\n", "utf8")
        writeFileSync(join(repoDir, "crates/norn-authz/src/scope_core.rs"), "pub fn b() -> bool { true }\n", "utf8")
        const gitEnv = {
          ...cleanProcEnv,
          GIT_AUTHOR_NAME: "test",
          GIT_AUTHOR_EMAIL: "test@example.com",
          GIT_COMMITTER_NAME: "test",
          GIT_COMMITTER_EMAIL: "test@example.com",
        }
        const gitInit = await Effect.runPromise(runCaptureExact(["git", "init"], repoDir, gitEnv))
        assert.equal(gitInit.exitCode, 0)
        const gitAdd = await Effect.runPromise(runCaptureExact(["git", "add", "."], repoDir, gitEnv))
        assert.equal(gitAdd.exitCode, 0)
        const gitCommit = await Effect.runPromise(runCaptureExact(["git", "commit", "-m", "init"], repoDir, gitEnv))
        assert.equal(gitCommit.exitCode, 0)

        const cargoStub = join(binDir, "cargo")
        writeFileSync(
          cargoStub,
          [
            "#!/bin/sh",
            'if [ "$1" = "nextest" ]; then exit 0; fi',
            'if [ "$1" = "mutants" ]; then',
            '  is_list=0',
            '  out_dir=""',
            '  file_arg=""',
            '  while [ $# -gt 0 ]; do',
            '    case "$1" in',
            '      --list) is_list=1 ;;',
            '      --output|-o) shift; out_dir="$1" ;;',
            '      -f) shift; file_arg="$1" ;;',
            '    esac',
            '    shift',
            '  done',
            '  if [ "$is_list" = "1" ]; then',
            '    printf \'[{"file":"%s","line":1,"column":1,"function":{"function_name":"a","return_type":"-> bool"},"replacement":"false","genre":"FnValue","package":"norn-kernel","name":"%s:1:1: replace a -> bool with false"}]\' "$file_arg" "$file_arg"',
            '    exit 0',
            '  fi',
            '  echo "$file_arg" >> "$STUB_TRACE_FILE"',
            '  if [ "$STUB_MODE" = "empty_obj" ] && [ -n "$out_dir" ]; then',
            '    mkdir -p "$out_dir/mutants.out"',
            '    printf "{}" > "$out_dir/mutants.out/outcomes.json"',
            '    exit 0',
            '  fi',
            '  if [ "$STUB_MODE" = "malformed_entry" ] && [ -n "$out_dir" ]; then',
            '    mkdir -p "$out_dir/mutants.out"',
            '    printf \'{"outcomes":[{"scenario":{"Mutant":{"name":"%s:1:1: replace a -> bool with false"}},"summary":"CaughtMutant","phase_results":[{"phase":"Build","process_status":"Success"},{"phase":"Test","process_status":{"Failure":100}}]},{}]}\' "$file_arg" > "$out_dir/mutants.out/outcomes.json"',
            '    exit 0',
            '  fi',
            '  exit 1',
            'fi',
            'exit 1',
            "",
          ].join("\n"),
          "utf8",
        )
        chmodSync(cargoStub, 0o755)
        const runProc = await Effect.runPromise(
          runCaptureExact(
            [process.execPath, cliScript, "run", "authz-read-token", "--out", runOutDir, "--public-key", pubKeyPath],
            repoDir,
            {
              ...cleanProcEnv,
              PATH: `${binDir}:${cleanProcEnv.PATH ?? ""}`,
              STUB_MODE: stubMode,
              STUB_TRACE_FILE: traceFile,
            },
          ),
        )
        assert.equal(runProc.exitCode, 1)
        const shardManifest = JSON.parse(readFileSync(join(runOutDir, "manifest.json"), "utf8")) as PublicShardManifest
        assert.equal(shardManifest.completed, false)
        assert(shardManifest.slices[0]!.publicErrorCodes.includes("runner_error"))
        const invokedFiles = readFileSync(traceFile, "utf8").trim().split("\n").filter(Boolean)
        assert.deepEqual(invokedFiles, ["crates/norn-authz/src/scope_core.rs"])
      }
    } finally {
      rmSync(tmpDir, { recursive: true, force: true })
    }
  })

  test("public shard manifests, merged manifest, markdown summary, and errors never leak survivor, timeout, filter, filename, or excerpt locations across all failure paths", () => {
    const canarySurvivor = "crates/norn-cell/src/write.rs:9876:54: replace canary_surv_fn -> bool with true"
    const canaryTimeout = "crates/norn-cell/src/write.rs:9875:43: replace canary_time_fn -> u64 with 0"
    const canaryUntested = "crates/norn-cell/src/write.rs:9874:32: replace canary_untest_fn -> u64 with 1"
    const canaryInfra = "crates/norn-cell/src/write.rs:9873:21: replace canary_infra_fn -> u64 with 2"
    const canaryUnviable = "crates/norn-cell/src/write.rs:9872:19: replace canary_unviable_fn -> u64 with 3"
    const canaryDuplicate = "crates/norn-cell/src/write.rs:9871:17: replace canary_dup_fn -> u64 with 4"
    const canaryUnknown = "crates/norn-cell/src/write.rs:9870:15: replace canary_unk_fn -> u64 with 5"
    const canaryUnviableExcerpt = "error[E0277]: CANARY_UNVIABLE_EXCERPT_9911 at crates/norn-cell/src/write.rs:9872:19"
    const canaryVerusSurvivor =
      "crates/norn-kernel/src/timer_schedule.rs:9869:13: replace canary_verus_surv_fn -> u64 with 0"
    const canaryVerusExcerpt = "error: CANARY_VERUS_EXCERPT_8822 at timer_schedule.rs:9869:13"

    const baseInventory = fullRawFileInventory()
    const writeMutants = [
      canarySurvivor,
      ...baseInventory["crates/norn-cell/src/write.rs"]!.slice(1),
    ]
    const writeTarget = targetById("cell-write")
    const writeAssigned0 = selectShardIds(writeMutants, 0, writeTarget.shardCount)
    const writeMutantsWithCanaries = [...writeMutants]
    const shard0Positions = [0, 22, 44, 66, 88, 110]
    writeMutantsWithCanaries[shard0Positions[0]!] = canarySurvivor
    writeMutantsWithCanaries[shard0Positions[1]!] = canaryTimeout
    writeMutantsWithCanaries[shard0Positions[2]!] = canaryUntested
    writeMutantsWithCanaries[shard0Positions[3]!] = canaryInfra
    writeMutantsWithCanaries[shard0Positions[4]!] = canaryUnviable
    writeMutantsWithCanaries[shard0Positions[5]!] = canaryDuplicate
    assert.equal(writeAssigned0.length, selectShardIds(writeMutantsWithCanaries, 0, writeTarget.shardCount).length)

    const rawFileInventory: Readonly<Record<string, readonly string[]>> = {
      ...baseInventory,
      "crates/norn-cell/src/write.rs": writeMutantsWithCanaries,
    }

    const writeAssigned = selectShardIds(writeMutantsWithCanaries, 0, writeTarget.shardCount)
    const writeBase = validPrivateSlice(writeTarget.id, 0, writeTarget.shardCount, writeMutantsWithCanaries, writeAssigned)
    const writeFailing: SliceManifest = {
      ...writeBase,
      caughtIds: writeAssigned.filter(
        id =>
          id !== canarySurvivor &&
          id !== canaryTimeout &&
          id !== canaryUntested &&
          id !== canaryInfra &&
          id !== canaryUnviable,
      ),
      missedIds: [canarySurvivor],
      timeoutIds: [canaryTimeout],
      untestedIds: [canaryUntested],
      infraErrorIds: [canaryInfra],
      unviableIds: [canaryUnviable],
      unviableEvidence: [
        {
          id: canaryUnviable,
          logPath: "log/bad.log",
          errorCodes: ["E0277"],
          matchedFile: false,
          diagnosticExcerpt: canaryUnviableExcerpt,
        },
      ],
      duplicateOutcomeIds: [canaryDuplicate],
      unknownOutcomeIds: [canaryUnknown],
      exitCode: 1,
    }
    const writeProjected = toPublicSliceManifest(writeFailing, writeTarget)
    assert(writeProjected.privateErrors.some(e => e.includes(canaryUnviable)))
    assert(writeProjected.privateErrors.some(e => e.includes(canaryDuplicate)))
    assert(writeProjected.privateErrors.some(e => e.includes(canaryUnknown)))

    const readTokenTarget = targetById("kernel-read-token")
    const readTokenDiscovered = rawFileInventory[readTokenTarget.file]!
    const readTokenBase = validPrivateSlice(readTokenTarget.id, 0, 1, readTokenDiscovered, readTokenDiscovered)
    const readTokenFailing: SliceManifest = {
      ...readTokenBase,
      caughtIds: readTokenDiscovered.slice(1),
      missedIds: [readTokenDiscovered[0]!],
      requiredCaught: evaluateRequiredCaught(readTokenTarget.requiredCaught, readTokenDiscovered.slice(1)),
      exitCode: 1,
    }
    const readTokenProjected = toPublicSliceManifest(readTokenFailing, readTokenTarget)
    assert(readTokenProjected.privateErrors.some(e => e.includes("validate_read_token -> true")))

    const verusTarget = targetById("kernel-timer-verus")
    const verusDiscovered = filterTargetMutants(rawFileInventory[verusTarget.file]!, verusTarget)
    const verusBase = validPrivateSlice(verusTarget.id, 0, 1, verusDiscovered, verusDiscovered)
    const verusFailing: SliceManifest = {
      ...verusBase,
      verusKilledIds: verusDiscovered.slice(2),
      verusKillEvidence: [
        {
          ...verusBase.verusKillEvidence[2]!,
          outputExcerpt: canaryVerusExcerpt,
          exitCode: 2,
        },
        ...verusBase.verusKillEvidence.slice(3),
      ],
      missedIds: [verusDiscovered[0]!],
      infraErrorIds: [verusDiscovered[1]!],
      equivalentVerifiedIds: verusBase.equivalentVerifiedIds.slice(1),
      equivalentEvidence: verusBase.equivalentEvidence.slice(1),
      exitCode: 1,
    }
    const verusProjected = toPublicSliceManifest(verusFailing, verusTarget)
    assert(verusProjected.publicSlice.publicErrorCodes.includes("equivalent_count_mismatch"))

    const shardManifests = fullValidManifests(rawFileInventory).map(shard => {
      if (shard.shardId === "cell-write-0") return { ...shard, slices: [writeProjected.publicSlice] }
      if (shard.shardId === "authz-read-token") {
        return {
          ...shard,
          slices: shard.slices.map(s => (s.targetId === "kernel-read-token" ? readTokenProjected.publicSlice : s)),
        }
      }
      if (shard.shardId === "kernel-timer-verus") return { ...shard, slices: [verusProjected.publicSlice] }
      return shard
    })
    const merged = verifyRunManifests(shardManifests, {
      expectedCommitSha: TEST_SHA,
      expectedKeyFingerprint: TEST_KEY_FINGERPRINT,
      planResult: "success",
      shardsResult: "failure",
      verusResult: "failure",
      rawFileInventory,
    })
    assert.equal(merged.ok, false)
    assert.equal(merged.totalMissed, 3)
    assert.equal(merged.totalTimeout, 1)
    assert.equal(merged.totalUntested, 1)
    assert.equal(merged.totalInfraErrors, 2)

    const markdown = renderCoverageMarkdown(merged)
    const allPublicText = [
      JSON.stringify(shardManifests),
      JSON.stringify(merged),
      markdown,
      merged.errors.join("\n"),
    ].join("\n")

    const forbiddenLeaks = [
      "canary_surv_fn",
      "canary_time_fn",
      "canary_untest_fn",
      "canary_infra_fn",
      "canary_unviable_fn",
      "canary_dup_fn",
      "canary_unk_fn",
      "canary_verus_surv_fn",
      "CANARY_UNVIABLE_EXCERPT_9911",
      "CANARY_VERUS_EXCERPT_8822",
      "9876:54",
      "9875:43",
      "9874:32",
      "9873:21",
      "9872:19",
      "9871:17",
      "9870:15",
      "9869:13",
      "validate_read_token -> true",
      "timer_schedule.rs",
      "write.rs",
      "read_token_check.rs",
      "outbox_generations.rs",
      "scope_core.rs",
      "nextestFilter",
      "reachingReason",
      "excludedTests",
      canaryVerusSurvivor,
      verusDiscovered[0]!,
      verusDiscovered[1]!,
    ]
    for (const token of forbiddenLeaks) {
      assert.equal(allPublicText.includes(token), false, `public output leaked forbidden token: ${token}`)
    }
  })
})
