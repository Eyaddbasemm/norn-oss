import { createHash } from "node:crypto"
import { appendFileSync, closeSync, existsSync, mkdtempSync, openSync, readdirSync, rmSync } from "node:fs"
import { tmpdir } from "node:os"
import { basename, dirname, join, resolve } from "node:path"
import { VERUS_VERSION } from "./local-fast-loop.ts"
import {
  type AppError,
  Effect,
  ScriptError,
  currentEnv,
  currentProcess,
  ensureDir,
  isRegularFile,
  readFileText,
  repoRootFromScript,
  writeFileText,
  writeLine,
} from "./lib/runtime.ts"

export const REPO = repoRootFromScript(import.meta.dir, 2)
export const NEXTEST_MUTANTS_PROFILE = "mutants"
export const NEXTEST_MUTANTS_CONFIG_REL = "scripts/ci/mutants-nextest.toml"
export const DEFAULT_TIMEOUT_MULTIPLIER = 3
export const DEFAULT_MINIMUM_TEST_TIMEOUT_SECONDS = 20
export const DEFAULT_BUILD_TIMEOUT_SECONDS = 600
export const DEFAULT_DEADLINE_MINUTES = 68
export const NEXTEST_TEST_RUN_FAILED_CODE = 100
export const CARGO_COMPILE_FAILED_CODE = 101
export const LET_CHAIN_OR_ERROR_MESSAGE = "`||` operators are not supported in let chain conditions"
export const LET_CHAIN_OR_SYNTHETIC_CODE = "UNCODED:let-chain-or"
export const SHARDING_STRATEGY = "round-robin" as const
export const ROTATED_TARGET_ID = "cell-write"
export const WRITE_ROTATION_BUCKETS = 4
export const NIGHTLY_ROTATION_ANCHOR_MS = (20 * 60 + 17) * 60 * 1_000
export const DEFAULT_REPORT_PUBLIC_KEY_REL = "scripts/ci/mutants-report.pub.pem"
export const PRIVATE_REPORT_FILENAME = "private-report.enc.json" as const
export const ENCRYPTED_REPORT_FORMAT = "norn-mutants-encrypted/v1" as const
export const ENCRYPTED_REPORT_ALG = "RSA-OAEP-256+A256GCM" as const
export const PUBLIC_MANIFEST_SCHEMA_VERSION = 4 as const
export const MIN_RSA_MODULUS_BITS = 3072 as const
export const CARGO_MUTANTS_VERSION = "27.1.0" as const
const COMMIT_SHA_RE = /^[0-9a-f]{40}$/i
export const REPO_REPORT_PUBLIC_KEY_FINGERPRINT =
  "8fc76a92ecf2d66e04962bce682aab10684618286d98da1d1698bbb5fa861ca2" as const
export const PUBLIC_SLICE_ERROR_CODES = [
  "discovery_failed",
  "runner_error",
  "baseline_failed",
  "deadline_exceeded",
  "working_tree_dirty",
  "unviable_evidence_invalid",
  "verus_kill_evidence_invalid",
  "equivalent_proof_failed",
  "equivalent_count_mismatch",
  "required_caught_failed",
  "duplicate_outcomes",
  "unknown_outcomes",
  "untested_mutants",
  "survived_mutants",
  "timeout_mutants",
  "infra_errors",
  "span_metadata_invalid",
  "verus_version_mismatch",
  "zero_caught",
  "slice_exited_nonzero",
  "count_invariant_failed",
] as const
export type PublicSliceErrorCode = (typeof PUBLIC_SLICE_ERROR_CODES)[number]
const PUBLIC_SLICE_ERROR_CODE_SET: ReadonlySet<string> = new Set(PUBLIC_SLICE_ERROR_CODES)
const SURVIVOR_ONLY_PUBLIC_ERROR_CODES: ReadonlySet<string> = new Set([
  "survived_mutants",
  "required_caught_failed",
  "zero_caught",
])
const ENCRYPTED_ENVELOPE_KEYS: ReadonlySet<string> = new Set([
  "format",
  "alg",
  "keyFingerprint",
  "aad",
  "wrappedKey",
  "iv",
  "ciphertext",
])
const PRIVATE_REPORT_META_KEYS: ReadonlySet<string> = new Set([
  "filename",
  "format",
  "alg",
  "keyFingerprint",
  "sha256",
  "bytes",
])
const BASELINE_METRICS_KEYS: ReadonlySet<string> = new Set([
  "summary",
  "buildSeconds",
  "testSeconds",
  "buildExitCode",
  "testExitCode",
  "verusVerifiedCount",
])
const PUBLIC_SHARD_MANIFEST_KEYS: ReadonlySet<string> = new Set([
  "schemaVersion",
  "shardId",
  "runner",
  "commitSha",
  "generatedAt",
  "completed",
  "deadlineExceeded",
  "privateReport",
  "slices",
])
const PUBLIC_SLICE_MANIFEST_KEYS: ReadonlySet<string> = new Set([
  "targetId",
  "mode",
  "package",
  "shardIndex",
  "shardCount",
  "sharding",
  "timeoutMultiplier",
  "minimumTestTimeoutSeconds",
  "buildTimeoutSeconds",
  "discoveredCount",
  "assignedCount",
  "caughtCount",
  "verusKilledCount",
  "verusKillEvidenceValidCount",
  "equivalentVerifiedCount",
  "equivalentEvidenceValidCount",
  "missedCount",
  "timeoutCount",
  "unviableCount",
  "unviableEvidenceValidCount",
  "infraErrorCount",
  "duplicateOutcomeCount",
  "unknownOutcomeCount",
  "untestedCount",
  "baseline",
  "derivedTestTimeoutSeconds",
  "requiredCaughtOk",
  "workingTreeCleanAfter",
  "deadlineExceeded",
  "exitCode",
  "cargoMutantsVersion",
  "verusVersion",
  "publicErrorCodes",
])
const MS_PER_UTC_DAY = 86_400_000
const MIN_VALID_EPOCH_DAY = 0
const MAX_VALID_EPOCH_DAY = 100_000
export const VERUS_MUTANT_FLAGS: readonly string[] = [
  "--crate-type=lib",
  "--edition=2024",
  "--no-cheating",
  "--num-threads",
  "1",
  "-Zcrate-attr=verus::untrusted",
]

export type TargetMode = "nextest" | "verus"

export interface DeclaredExclusion {
  readonly scope: string
  readonly reason: string
}

export interface EquivalentMutantSpec {
  readonly file: string
  readonly name: string
  readonly reason: string
}

export interface RequiredCaughtRule {
  readonly label: string
  readonly pattern: string
}

export interface MutantTargetSpec {
  readonly id: string
  readonly mode: TargetMode
  readonly package: string
  readonly file: string
  readonly unviableDiagnosticFiles: readonly string[]
  readonly examineRegex: string | null
  readonly excludeRegexes: readonly string[]
  readonly testPackages: readonly string[]
  readonly cargoFeatures: readonly string[]
  readonly cargoTargets: readonly string[]
  readonly nextestFilter: string
  readonly reachingReason: string
  readonly excludedTests: readonly DeclaredExclusion[]
  readonly shardCount: number
  readonly timeoutMultiplier: number
  readonly minimumTestTimeoutSeconds: number
  readonly buildTimeoutSeconds: number
  readonly requiredCaught: readonly RequiredCaughtRule[]
}

export interface ShardSliceRef {
  readonly targetId: string
  readonly shardIndex: number
  readonly shardCount: number
}

export interface MutantShardSpec {
  readonly id: string
  readonly runner: TargetMode
  readonly slices: readonly ShardSliceRef[]
}

export function escapeRegExp(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")
}

export function exactMutantRegex(name: string): string {
  return `^${escapeRegExp(name)}$`
}

export const EQUIVALENT_MUTANTS: readonly EquivalentMutantSpec[] = [
  {
    file: "crates/norn-kernel/src/timer_schedule.rs",
    name: "crates/norn-kernel/src/timer_schedule.rs:122:26: replace < with <= in double_backoff",
    reason: "behaviorally equivalent: when sum == cap, both branches return sum == cap (Verus-verified)",
  },
  {
    file: "crates/norn-kernel/src/timer_schedule.rs",
    name: "crates/norn-kernel/src/timer_schedule.rs:143:67: replace > with >= in retry_deadline",
    reason: "behaviorally equivalent: when at == due, both branches return at == due (Verus-verified)",
  },
  {
    file: "crates/norn-kernel/src/timer_schedule.rs",
    name: "crates/norn-kernel/src/timer_schedule.rs:281:15: replace < with <= in effective_now",
    reason: "behaviorally equivalent: when sample == floor, both branches return sample == floor (Verus-verified)",
  },
] as const

export const MUTANT_TARGETS: readonly MutantTargetSpec[] = [
  {
    id: "authz-scope",
    mode: "nextest",
    package: "norn-authz",
    file: "crates/norn-authz/src/scope_core.rs",
    unviableDiagnosticFiles: [],
    examineRegex: null,
    excludeRegexes: [],
    testPackages: ["norn-authz"],
    cargoFeatures: [],
    cargoTargets: [],
    nextestFilter: "package(norn-authz) & !test(/^source_acl::/)",
    reachingReason: "pub(crate) scope dimension helpers exercised by norn-authz policy, request, and principal input suites",
    excludedTests: [
      {
        scope: "package(norn-authz) & test(/^source_acl::/)",
        reason: "source ACL intersection tests do not call scope_core dimension helpers",
      },
    ],
    shardCount: 1,
    timeoutMultiplier: DEFAULT_TIMEOUT_MULTIPLIER,
    minimumTestTimeoutSeconds: DEFAULT_MINIMUM_TEST_TIMEOUT_SECONDS,
    buildTimeoutSeconds: DEFAULT_BUILD_TIMEOUT_SECONDS,
    requiredCaught: [],
  },
  {
    id: "kernel-read-token",
    mode: "nextest",
    package: "norn-kernel",
    file: "crates/norn-kernel/src/read_token_check.rs",
    unviableDiagnosticFiles: [],
    examineRegex: null,
    excludeRegexes: [],
    testPackages: ["norn-kernel"],
    cargoFeatures: [],
    cargoTargets: ["--lib"],
    nextestFilter: "package(norn-kernel) & test(/^read_envelope::tests::/)",
    reachingReason: "exhaustive truth-table law in norn-kernel read_envelope::tests covers all validate_read_token and accepts combinations directly",
    excludedTests: [
      {
        scope: "(package(norn-kernel) & !test(/^read_envelope::tests::/)) | package(norn-cell)",
        reason: "read_envelope::tests exhaustively covers every input combination of validate_read_token and accepts without compiling norn-cell",
      },
    ],
    shardCount: 1,
    timeoutMultiplier: DEFAULT_TIMEOUT_MULTIPLIER,
    minimumTestTimeoutSeconds: DEFAULT_MINIMUM_TEST_TIMEOUT_SECONDS,
    buildTimeoutSeconds: DEFAULT_BUILD_TIMEOUT_SECONDS,
    requiredCaught: [
      {
        label: "validate_read_token -> true",
        pattern: "^crates/norn-kernel/src/read_token_check[.]rs:[0-9]+:[0-9]+: replace validate_read_token -> bool with true$",
      },
      {
        label: "validate_read_token -> false",
        pattern: "^crates/norn-kernel/src/read_token_check[.]rs:[0-9]+:[0-9]+: replace validate_read_token -> bool with false$",
      },
    ],
  },
  {
    id: "kernel-version",
    mode: "nextest",
    package: "norn-kernel",
    file: "crates/norn-kernel/src/version_check.rs",
    unviableDiagnosticFiles: ["crates/norn-kernel/src/cell_host.rs"],
    examineRegex: null,
    excludeRegexes: [],
    testPackages: ["norn-kernel", "norn-cell"],
    cargoFeatures: [],
    cargoTargets: [],
    nextestFilter:
      "(package(norn-kernel) & (test(/^interface_laws::/) | test(/^action_commit::/) | test(/^decision_commit::/))) | (package(norn-cell) & (test(/^v2_blind_cashier::/) | test(/^interface_laws::/) | test(/^suites::cell_identity::/) | test(/^suites::restore::a_restore_repeats_every_deletion/) | test(/^cell_host::a_deletion_/) | test(=cell_host::admission_across_hosts)))",
    reachingReason: "FactVersion successor and deletion checks reached via kernel commit/interface and cell deletion/interface/admission suites",
    excludedTests: [
      {
        scope: "non-commit norn-kernel tests and other norn-cell suites",
        reason: "other norn-cell suites that commit creations reach has_committed_deletion only redundantly on live/fresh rows already covered by the selected kernel commit/interface and cell deletion/identity/admission suites; checked_next_version is compile-time asserted in cell_host.rs",
      },
    ],
    shardCount: 1,
    timeoutMultiplier: DEFAULT_TIMEOUT_MULTIPLIER,
    minimumTestTimeoutSeconds: DEFAULT_MINIMUM_TEST_TIMEOUT_SECONDS,
    buildTimeoutSeconds: DEFAULT_BUILD_TIMEOUT_SECONDS,
    requiredCaught: [],
  },
  {
    id: "kernel-outbox",
    mode: "nextest",
    package: "norn-kernel",
    file: "crates/norn-kernel/src/world/outbox.rs",
    unviableDiagnosticFiles: [],
    examineRegex: null,
    excludeRegexes: [],
    testPackages: ["norn-kernel", "norn-cell"],
    cargoFeatures: [],
    cargoTargets: [],
    nextestFilter:
      "(package(norn-kernel) & (test(/world::outbox::/) | test(/^outbox_ledger::/))) | (package(norn-cell) & (test(/^v2_connector_receipt::/) | test(/^vopr::/) | test(/^suites::recovery::/) | (test(/^suites::restore::/) & !test(=suites::restore::link_changes_do_not_depend_on_their_order_and_restore_as_recorded)) | test(/^dst_protocols::/) | test(/^multi_cell_commitment::/) | test(/^cell_host::/)))",
    reachingReason: "outbox state transitions and OperationKey derivation reached via kernel outbox/outbox_ledger and cell outbox/restore/host/vopr suites",
    excludedTests: [
      {
        scope: "package(norn-kernel) outside world::outbox and outbox_ledger; package(norn-cell) outside outbox/restore/recovery/dst/vopr/cell_host and link_changes_do_not_depend_on_their_order_and_restore_as_recorded",
        reason: "excluded suites do not enqueue, claim, fence, or derive keys for outbox commands",
      },
    ],
    shardCount: 4,
    timeoutMultiplier: DEFAULT_TIMEOUT_MULTIPLIER,
    minimumTestTimeoutSeconds: DEFAULT_MINIMUM_TEST_TIMEOUT_SECONDS,
    buildTimeoutSeconds: DEFAULT_BUILD_TIMEOUT_SECONDS,
    requiredCaught: [],
  },
  {
    id: "kernel-timer-core",
    mode: "nextest",
    package: "norn-kernel",
    file: "crates/norn-kernel/src/timer_schedule.rs",
    unviableDiagnosticFiles: [],
    examineRegex: "(?:replace | in )(eligible|effective_now|next_due)\\b",
    excludeRegexes: [
      "replace eligible -> bool with true$",
      exactMutantRegex(EQUIVALENT_MUTANTS[2]!.name),
    ],
    testPackages: ["norn-cell"],
    cargoFeatures: [],
    cargoTargets: ["--test", "suites"],
    nextestFilter: "package(norn-cell) & (test(/^vopr::/) | test(/^sod_typed_paths::/))",
    reachingReason: "eligible, effective_now, and unverified next_due paths exercised directly by norn-cell vopr and sod_typed_paths suites",
    excludedTests: [
      {
        scope: "all norn-kernel, norn-api, and other norn-cell suites",
        reason: "vopr and sod_typed_paths directly cover eligible, effective_now, and next_due; the remaining non-equivalent timer_schedule mutants are killed by kernel-timer-api or Verus contract rejection in kernel-timer-verus",
      },
    ],
    shardCount: 1,
    timeoutMultiplier: DEFAULT_TIMEOUT_MULTIPLIER,
    minimumTestTimeoutSeconds: DEFAULT_MINIMUM_TEST_TIMEOUT_SECONDS,
    buildTimeoutSeconds: DEFAULT_BUILD_TIMEOUT_SECONDS,
    requiredCaught: [],
  },
  {
    id: "kernel-timer-api",
    mode: "nextest",
    package: "norn-kernel",
    file: "crates/norn-kernel/src/timer_schedule.rs",
    unviableDiagnosticFiles: [],
    examineRegex: "(?:replace | in )(earliest|dispatch_window|wake_after_turn|timer_wake|jumped_ahead|deadline)\\b",
    excludeRegexes: ["replace > with >= in jumped_ahead$"],
    testPackages: ["norn-api"],
    cargoFeatures: ["norn-api/native", "norn-api/datafusion"],
    cargoTargets: ["--lib"],
    nextestFilter: "package(norn-api) & test(/^actions::timers::tests::/)",
    reachingReason: "API timer driver helpers (earliest, dispatch_window, wake_after_turn, timer_wake, jumped_ahead, deadline) exercised by norn-api actions::timers::tests",
    excludedTests: [
      {
        scope: "package(norn-api) outside actions::timers::tests and all non-API crates",
        reason: "norn-api timer driver tests exercise these six functions; the exact jumped_ahead boundary mutant and remaining non-equivalent timer_schedule mutants are killed by Verus contract rejection in kernel-timer-verus",
      },
    ],
    shardCount: 2,
    timeoutMultiplier: DEFAULT_TIMEOUT_MULTIPLIER,
    minimumTestTimeoutSeconds: DEFAULT_MINIMUM_TEST_TIMEOUT_SECONDS,
    buildTimeoutSeconds: DEFAULT_BUILD_TIMEOUT_SECONDS,
    requiredCaught: [],
  },
  {
    id: "kernel-timer-verus",
    mode: "verus",
    package: "norn-kernel",
    file: "crates/norn-kernel/src/timer_schedule.rs",
    unviableDiagnosticFiles: [],
    examineRegex:
      "(?:replace | in )(retry_attempt|double_backoff|retry_deadline|alarm_after_firing|agreed_time|steady_now)\\b|replace eligible -> bool with true$|replace > with >= in jumped_ahead$",
    excludeRegexes: [
      exactMutantRegex(EQUIVALENT_MUTANTS[0]!.name),
      exactMutantRegex(EQUIVALENT_MUTANTS[1]!.name),
    ],
    testPackages: [],
    cargoFeatures: [],
    cargoTargets: [],
    nextestFilter: "",
    reachingReason:
      "pinned Verus verifies timer_schedule.rs directly and requires each mutated function's own postcondition to reject the mutant, plus proves behavioral equivalence for all three exact-named EQUIVALENT_MUTANTS",
    excludedTests: [],
    shardCount: 1,
    timeoutMultiplier: DEFAULT_TIMEOUT_MULTIPLIER,
    minimumTestTimeoutSeconds: DEFAULT_MINIMUM_TEST_TIMEOUT_SECONDS,
    buildTimeoutSeconds: DEFAULT_BUILD_TIMEOUT_SECONDS,
    requiredCaught: [],
  },
  {
    id: "cell-outbox-generations",
    mode: "nextest",
    package: "norn-cell",
    file: "crates/norn-cell/src/outbox_generations.rs",
    unviableDiagnosticFiles: [],
    examineRegex: null,
    excludeRegexes: [],
    testPackages: ["norn-cell"],
    cargoFeatures: [],
    cargoTargets: ["--lib", "--test", "suites"],
    nextestFilter:
      "package(norn-cell) & (test(/^outbox_generations::tests::/) | test(/^v2_connector_receipt::/) | test(/^vopr::/) | test(/^suites::recovery::/) | (test(/^suites::restore::/) & !test(=suites::restore::link_changes_do_not_depend_on_their_order_and_restore_as_recorded)) | test(/^dst_protocols::/) | test(/^multi_cell_commitment::/) | test(/^cell_host::/))",
    reachingReason: "outbox generation fencing, claim, reconciliation, and late-outcome paths in norn-cell",
    excludedTests: [
      {
        scope: "non-outbox norn-cell suites including ledger_export and suites::restore::link_changes_do_not_depend_on_their_order_and_restore_as_recorded",
        reason: "excluded suites do not enqueue, claim, reconcile, or restore-fence outbox generations",
      },
    ],
    shardCount: 6,
    timeoutMultiplier: DEFAULT_TIMEOUT_MULTIPLIER,
    minimumTestTimeoutSeconds: DEFAULT_MINIMUM_TEST_TIMEOUT_SECONDS,
    buildTimeoutSeconds: DEFAULT_BUILD_TIMEOUT_SECONDS,
    requiredCaught: [],
  },
  {
    id: "cell-write",
    mode: "nextest",
    package: "norn-cell",
    file: "crates/norn-cell/src/write.rs",
    unviableDiagnosticFiles: [],
    examineRegex: null,
    excludeRegexes: [],
    testPackages: ["norn-cell"],
    cargoFeatures: [],
    cargoTargets: ["--lib", "--test", "suites"],
    nextestFilter:
      "package(norn-cell) & !(test(/^compression::/) | test(/^error::/) | test(/^git_lake::/) | test(/^history_selection::/) | test(/^lake_store::/) | test(/^search::/) | test(/^host::helpers::/) | test(/^transparency::tests::/))",
    reachingReason: "SQLite Writer commit, identity, marking, link, quantity, and effect paths in norn-cell",
    excludedTests: [
      {
        scope: "compression:: | error:: | git_lake:: | history_selection:: | lake_store:: | search:: | host::helpers:: | transparency::tests::",
        reason: "standalone storage, history-selection, search, error, helper, and Merkle unit tests that do not construct Writer",
      },
    ],
    shardCount: 22,
    timeoutMultiplier: DEFAULT_TIMEOUT_MULTIPLIER,
    minimumTestTimeoutSeconds: DEFAULT_MINIMUM_TEST_TIMEOUT_SECONDS,
    buildTimeoutSeconds: DEFAULT_BUILD_TIMEOUT_SECONDS,
    requiredCaught: [],
  },
] as const

function numberedShards(
  prefix: string,
  targetId: string,
  shardCount: number,
  runner: TargetMode = "nextest",
): readonly MutantShardSpec[] {
  return Array.from({ length: shardCount }, (_, shardIndex) => ({
    id: `${prefix}-${shardIndex}`,
    runner,
    slices: [{ targetId, shardIndex, shardCount }],
  }))
}

export const MUTANT_SHARDS: readonly MutantShardSpec[] = [
  {
    id: "authz-read-token",
    runner: "nextest",
    slices: [
      { targetId: "authz-scope", shardIndex: 0, shardCount: 1 },
      { targetId: "kernel-read-token", shardIndex: 0, shardCount: 1 },
    ],
  },
  {
    id: "kernel-version",
    runner: "nextest",
    slices: [{ targetId: "kernel-version", shardIndex: 0, shardCount: 1 }],
  },
  ...numberedShards("kernel-outbox", "kernel-outbox", 4),
  {
    id: "kernel-timer-core",
    runner: "nextest",
    slices: [{ targetId: "kernel-timer-core", shardIndex: 0, shardCount: 1 }],
  },
  ...numberedShards("kernel-timer-api", "kernel-timer-api", 2),
  {
    id: "kernel-timer-verus",
    runner: "verus",
    slices: [{ targetId: "kernel-timer-verus", shardIndex: 0, shardCount: 1 }],
  },
  ...numberedShards("cell-outbox", "cell-outbox-generations", 6),
  ...numberedShards("cell-write", "cell-write", 22),
] as const

export const NEXTEST_MUTANT_SHARDS: readonly MutantShardSpec[] = MUTANT_SHARDS.filter(
  shard => shard.runner === "nextest",
)

export const VERUS_MUTANT_SHARDS: readonly MutantShardSpec[] = MUTANT_SHARDS.filter(
  shard => shard.runner === "verus",
)

export interface MutantsMatrixPlan {
  readonly mode: "rotate" | "all" | "bucket"
  readonly rotatedTargetId: string
  readonly bucketCount: number
  readonly writeBucket: number | null
  readonly epochDay: number
  readonly dateUtc: string
  readonly nextestShards: readonly string[]
  readonly verusShards: readonly string[]
  readonly expectedShards: readonly string[]
  readonly deferredShards: readonly string[]
}

export interface RotationSummary {
  readonly targetId: string
  readonly bucketCount: number
  readonly writeBucket: number | null
  readonly partialNight: boolean
}

export interface BucketCoverageStatus {
  readonly bucket: number
  readonly shardIds: readonly string[]
  readonly lastCompleteDateUtc: string | null
  readonly lastCompleteCommitSha: string | null
  readonly lastCompleteEpochDay: number | null
  readonly lastCompletePassed: boolean | null
  readonly ageNights: number | null
  readonly stale: boolean
}

export type HistoryStatus = "ok" | "partial" | "unavailable"

export function isValidEpochDay(value: unknown): value is number {
  return (
    typeof value === "number" &&
    Number.isInteger(value) &&
    value >= MIN_VALID_EPOCH_DAY &&
    value <= MAX_VALID_EPOCH_DAY
  )
}

export function epochDayUtc(nowMs: number): number {
  if (!Number.isFinite(nowMs)) {
    throw new Error(`invalid timestamp ms: ${nowMs}`)
  }
  return Math.floor(nowMs / MS_PER_UTC_DAY)
}

export function rotationDayUtc(nowMs: number, anchorMs: number = NIGHTLY_ROTATION_ANCHOR_MS): number {
  if (!Number.isFinite(nowMs)) {
    throw new Error(`invalid timestamp ms: ${nowMs}`)
  }
  if (!Number.isFinite(anchorMs)) {
    throw new Error(`invalid anchor ms: ${anchorMs}`)
  }
  return Math.floor((nowMs - anchorMs) / MS_PER_UTC_DAY)
}

export function epochDayToIsoDate(epochDay: number): string {
  if (!isValidEpochDay(epochDay)) {
    throw new Error(`invalid epoch day: ${epochDay}`)
  }
  return new Date(epochDay * MS_PER_UTC_DAY).toISOString().slice(0, 10)
}

export function selectWriteRotationBucket(
  nowMs: number,
  bucketCount: number = WRITE_ROTATION_BUCKETS,
  anchorMs: number = NIGHTLY_ROTATION_ANCHOR_MS,
): number {
  if (!Number.isInteger(bucketCount) || bucketCount < 1) {
    throw new Error(`invalid bucketCount: ${bucketCount}`)
  }
  const day = rotationDayUtc(nowMs, anchorMs)
  return ((day % bucketCount) + bucketCount) % bucketCount
}

export function partitionIndicesIntoBuckets(
  shardCount: number,
  bucketCount: number = WRITE_ROTATION_BUCKETS,
): readonly (readonly number[])[] {
  if (!Number.isInteger(shardCount) || shardCount < 0) {
    throw new Error(`invalid shardCount: ${shardCount}`)
  }
  if (!Number.isInteger(bucketCount) || bucketCount < 1) {
    throw new Error(`invalid bucketCount: ${bucketCount}`)
  }
  const buckets: number[][] = Array.from({ length: bucketCount }, () => [])
  for (let index = 0; index < shardCount; index += 1) {
    buckets[index % bucketCount]!.push(index)
  }
  return buckets
}

export function parseWriteBucketMode(
  raw: string | undefined,
  bucketCount: number = WRITE_ROTATION_BUCKETS,
):
  | { readonly kind: "rotate" }
  | { readonly kind: "all" }
  | { readonly kind: "bucket"; readonly bucket: number }
  | null {
  if (!Number.isInteger(bucketCount) || bucketCount < 1) return null
  const trimmed = (raw ?? "").trim()
  if (trimmed === "" || trimmed === "rotate") return { kind: "rotate" }
  if (trimmed === "all") return { kind: "all" }
  if (/^\d+$/.test(trimmed)) {
    const parsed = Number.parseInt(trimmed, 10)
    if (Number.isInteger(parsed) && parsed >= 0 && parsed < bucketCount) {
      return { kind: "bucket", bucket: parsed }
    }
  }
  return null
}

function isShardSelectedForWriteBucket(
  shard: MutantShardSpec,
  writeBucket: number | null,
  bucketCount: number,
): boolean {
  if (writeBucket === null) return true
  const rotatedSlices = shard.slices.filter(slice => slice.targetId === ROTATED_TARGET_ID)
  if (rotatedSlices.length === 0) return true
  return rotatedSlices.every(slice => slice.shardIndex % bucketCount === writeBucket)
}

export function planMutantsMatrix(options: {
  readonly mode?: string
  readonly nowMs?: number
  readonly shards?: readonly MutantShardSpec[]
  readonly bucketCount?: number
} = {}): MutantsMatrixPlan {
  const bucketCount = options.bucketCount ?? WRITE_ROTATION_BUCKETS
  if (!Number.isInteger(bucketCount) || bucketCount < 1) {
    throw new Error(`invalid bucketCount: ${bucketCount}`)
  }
  const parsedMode = parseWriteBucketMode(options.mode, bucketCount)
  if (!parsedMode) {
    throw new Error(`invalid write bucket mode '${options.mode}'; expected rotate, all, or 0..${bucketCount - 1}`)
  }
  const nowMs = options.nowMs ?? Date.now()
  const epochDay = rotationDayUtc(nowMs)
  const dateUtc = epochDayToIsoDate(epochDay)
  const writeBucket =
    parsedMode.kind === "all"
      ? null
      : parsedMode.kind === "rotate"
        ? selectWriteRotationBucket(nowMs, bucketCount)
        : parsedMode.bucket
  const shards = options.shards ?? MUTANT_SHARDS
  const nextestShards: string[] = []
  const deferredShards: string[] = []
  const verusShards: string[] = []
  for (const shard of shards) {
    if (shard.runner === "verus") {
      verusShards.push(shard.id)
      continue
    }
    if (isShardSelectedForWriteBucket(shard, writeBucket, bucketCount)) {
      nextestShards.push(shard.id)
    } else {
      deferredShards.push(shard.id)
    }
  }
  return {
    mode: parsedMode.kind,
    rotatedTargetId: ROTATED_TARGET_ID,
    bucketCount,
    writeBucket,
    epochDay,
    dateUtc,
    nextestShards,
    verusShards,
    expectedShards: [...nextestShards, ...verusShards],
    deferredShards,
  }
}

export interface LineCol {
  readonly line: number
  readonly column: number
}

export interface MutantSpan {
  readonly start: LineCol
  readonly end: LineCol
}

export interface MutantFunctionInfo {
  readonly function_name: string
  readonly return_type?: string
  readonly span: MutantSpan
}

export interface MutantJsonEntry {
  readonly name?: string
  readonly file?: string
  readonly replacement?: string
  readonly span?: MutantSpan
  readonly function?: MutantFunctionInfo
}

export interface BaselineMetrics {
  readonly summary: "Success" | "BuildFailed" | "TestFailed" | "DeadlineExceeded" | "Skipped"
  readonly buildSeconds: number | null
  readonly testSeconds: number | null
  readonly buildExitCode: number | null
  readonly testExitCode: number | null
  readonly verusVerifiedCount: number | null
}

export interface RequiredCaughtResult {
  readonly label: string
  readonly pattern: string
  readonly matched: boolean
}

export interface VerusKillEvidence {
  readonly id: string
  readonly exitCode: number
  readonly verified: number
  readonly errors: number
  readonly allowedStartLine: number
  readonly allowedEndLine: number
  readonly outputExcerpt: string
}

export interface VerusEquivEvidence {
  readonly name: string
  readonly exitCode: number
  readonly verified: number
  readonly errors: number
}

export interface UnviableEvidence {
  readonly id: string
  readonly logPath: string | null
  readonly errorCodes: readonly string[]
  readonly matchedFile: boolean
  readonly diagnosticExcerpt: string
}

export interface VerusLineBounds {
  readonly start: number
  readonly end: number
}

export interface EncryptedReportEnvelope {
  readonly format: typeof ENCRYPTED_REPORT_FORMAT
  readonly alg: typeof ENCRYPTED_REPORT_ALG
  readonly keyFingerprint: string
  readonly aad: string
  readonly wrappedKey: string
  readonly iv: string
  readonly ciphertext: string
}

export interface PrivateReportMetadata {
  readonly filename: typeof PRIVATE_REPORT_FILENAME
  readonly format: typeof ENCRYPTED_REPORT_FORMAT
  readonly alg: typeof ENCRYPTED_REPORT_ALG
  readonly keyFingerprint: string
  readonly sha256: string
  readonly bytes: number
}

export interface PublicSliceManifest {
  readonly targetId: string
  readonly mode: TargetMode
  readonly package: string
  readonly shardIndex: number
  readonly shardCount: number
  readonly sharding: typeof SHARDING_STRATEGY | "single"
  readonly timeoutMultiplier: number
  readonly minimumTestTimeoutSeconds: number
  readonly buildTimeoutSeconds: number
  readonly discoveredCount: number
  readonly assignedCount: number
  readonly caughtCount: number
  readonly verusKilledCount: number
  readonly verusKillEvidenceValidCount: number
  readonly equivalentVerifiedCount: number
  readonly equivalentEvidenceValidCount: number
  readonly missedCount: number
  readonly timeoutCount: number
  readonly unviableCount: number
  readonly unviableEvidenceValidCount: number
  readonly infraErrorCount: number
  readonly duplicateOutcomeCount: number
  readonly unknownOutcomeCount: number
  readonly untestedCount: number
  readonly baseline: BaselineMetrics
  readonly derivedTestTimeoutSeconds: number | null
  readonly requiredCaughtOk: boolean
  readonly workingTreeCleanAfter: boolean
  readonly deadlineExceeded: boolean
  readonly exitCode: number
  readonly cargoMutantsVersion: string | null
  readonly verusVersion: string | null
  readonly publicErrorCodes: readonly PublicSliceErrorCode[]
}

export interface PublicShardManifest {
  readonly schemaVersion: typeof PUBLIC_MANIFEST_SCHEMA_VERSION
  readonly shardId: string
  readonly runner: TargetMode
  readonly commitSha: string
  readonly generatedAt: string
  readonly completed: boolean
  readonly deadlineExceeded: boolean
  readonly privateReport: PrivateReportMetadata
  readonly slices: readonly PublicSliceManifest[]
}

export interface PrivateSliceDetails {
  readonly slice: SliceManifest
  readonly privateErrors: readonly string[]
  readonly cargoMutantsLogExcerpt: string | null
}

export interface PrivateShardReport {
  readonly schemaVersion: typeof PUBLIC_MANIFEST_SCHEMA_VERSION
  readonly shardId: string
  readonly runner: TargetMode
  readonly commitSha: string
  readonly generatedAt: string
  readonly completed: boolean
  readonly deadlineExceeded: boolean
  readonly slices: readonly PrivateSliceDetails[]
}

export interface SliceManifest {
  readonly targetId: string
  readonly mode: TargetMode
  readonly package: string
  readonly file: string
  readonly examineRegex: string | null
  readonly excludeRegexes: readonly string[]
  readonly shardIndex: number
  readonly shardCount: number
  readonly sharding: typeof SHARDING_STRATEGY | "single"
  readonly testPackages: readonly string[]
  readonly cargoFeatures: readonly string[]
  readonly cargoTargets: readonly string[]
  readonly nextestProfile: string | null
  readonly nextestConfig: string | null
  readonly nextestFilter: string
  readonly reachingReason: string
  readonly excludedTests: readonly DeclaredExclusion[]
  readonly timeoutMultiplier: number
  readonly minimumTestTimeoutSeconds: number
  readonly buildTimeoutSeconds: number
  readonly discoveredIds: readonly string[]
  readonly assignedIds: readonly string[]
  readonly caughtIds: readonly string[]
  readonly verusKilledIds: readonly string[]
  readonly verusKillEvidence: readonly VerusKillEvidence[]
  readonly equivalentVerifiedIds: readonly string[]
  readonly equivalentEvidence: readonly VerusEquivEvidence[]
  readonly missedIds: readonly string[]
  readonly timeoutIds: readonly string[]
  readonly unviableIds: readonly string[]
  readonly unviableEvidence: readonly UnviableEvidence[]
  readonly infraErrorIds: readonly string[]
  readonly duplicateOutcomeIds: readonly string[]
  readonly unknownOutcomeIds: readonly string[]
  readonly untestedIds: readonly string[]
  readonly baseline: BaselineMetrics
  readonly derivedTestTimeoutSeconds: number | null
  readonly requiredCaught: readonly RequiredCaughtResult[]
  readonly workingTreeCleanAfter: boolean
  readonly deadlineExceeded: boolean
  readonly exitCode: number
  readonly cargoMutantsVersion: string | null
  readonly verusVersion: string | null
  readonly errors: readonly string[]
}

export type ShardManifest = PublicShardManifest

export interface EquivalentMutantSummary {
  readonly declaredCount: number
  readonly presentCount: number
  readonly verifiedByVerusCount: number
}

export interface TargetCoverageSummary {
  readonly targetId: string
  readonly mode: TargetMode
  readonly package: string
  readonly discoveredTotal: number
  readonly assignedTotal: number
  readonly viableTestedTotal: number
  readonly checkedTotal: number
  readonly caught: number
  readonly verusKilled: number
  readonly equivalentVerified: number
  readonly missed: number
  readonly timeout: number
  readonly unviable: number
  readonly infraErrors: number
  readonly untested: number
  readonly shardsExpected: number
  readonly shardsScheduled: readonly number[]
  readonly shardsDeferred: readonly number[]
  readonly shardsPresent: readonly number[]
  readonly deferredMutantCount: number
  readonly maxBaselineTestSeconds: number | null
  readonly maxDerivedTestTimeoutSeconds: number | null
  readonly requiredCaughtOk: boolean
  readonly fullyTested: boolean
  readonly ok: boolean
}

export interface RunCoverageManifest {
  readonly schemaVersion: typeof PUBLIC_MANIFEST_SCHEMA_VERSION
  readonly expectedCommitSha: string | null
  readonly planResult: string | null
  readonly shardsResult: string | null
  readonly verusResult: string | null
  readonly epochDay: number | null
  readonly dateUtc: string | null
  readonly rotation: RotationSummary
  readonly commitShas: readonly string[]
  readonly generatedAt: string
  readonly totalRawFileMutants: number
  readonly totalEquivalentMutants: number
  readonly totalEquivalentVerified: number
  readonly totalDiscovered: number
  readonly totalAssigned: number
  readonly totalViableTested: number
  readonly totalChecked: number
  readonly totalCaught: number
  readonly totalVerusKilled: number
  readonly totalMissed: number
  readonly totalTimeout: number
  readonly totalUnviable: number
  readonly totalInfraErrors: number
  readonly totalUntested: number
  readonly shardsExpected: readonly string[]
  readonly shardsPresent: readonly string[]
  readonly shardsDeferred: readonly string[]
  readonly historyStatus: HistoryStatus
  readonly bucketCoverage: readonly BucketCoverageStatus[]
  readonly equivalentSummary: EquivalentMutantSummary
  readonly targets: readonly TargetCoverageSummary[]
  readonly errors: readonly string[]
  readonly ok: boolean
}

export interface OutcomeEntry {
  readonly scenario?: "Baseline" | { readonly Mutant?: MutantJsonEntry }
  readonly summary?: string
  readonly log_path?: string | null
  readonly phase_results?: readonly {
    readonly phase?: string
    readonly duration?: number
    readonly process_status?: "Success" | "Timeout" | "Other" | { readonly Failure?: number } | { readonly Signalled?: number }
  }[]
}

export interface OutcomesJson {
  readonly outcomes?: readonly OutcomeEntry[]
  readonly cargo_mutants_version?: string
}

export interface ClassifiedOutcomes {
  readonly caughtIds: readonly string[]
  readonly missedIds: readonly string[]
  readonly timeoutIds: readonly string[]
  readonly unviableIds: readonly string[]
  readonly unviableEvidence: readonly UnviableEvidence[]
  readonly infraErrorIds: readonly string[]
  readonly duplicateOutcomeIds: readonly string[]
  readonly unknownOutcomeIds: readonly string[]
  readonly untestedIds: readonly string[]
}

export interface VerusSummary {
  readonly verified: number
  readonly errors: number
}

const TARGET_BY_ID: ReadonlyMap<string, MutantTargetSpec> = new Map(
  MUTANT_TARGETS.map(target => [target.id, target]),
)

const SHARD_BY_ID: ReadonlyMap<string, MutantShardSpec> = new Map(
  MUTANT_SHARDS.map(shard => [shard.id, shard]),
)

export function targetById(id: string): MutantTargetSpec {
  const target = TARGET_BY_ID.get(id)
  if (!target) {
    throw new Error(`unknown mutant target: ${id}`)
  }
  return target
}

export function shardById(id: string): MutantShardSpec {
  const shard = SHARD_BY_ID.get(id)
  if (!shard) {
    throw new Error(`unknown mutant shard: ${id}`)
  }
  return shard
}

export function uniqueMutatedFiles(
  targets: readonly MutantTargetSpec[] = MUTANT_TARGETS,
): readonly { readonly package: string; readonly file: string }[] {
  const seen = new Map<string, string>()
  for (const target of targets) {
    if (!seen.has(target.file)) {
      seen.set(target.file, target.package)
    }
  }
  return [...seen.entries()].map(([file, pkg]) => ({ package: pkg, file }))
}

export function filterTargetMutants(
  rawFileMutants: readonly string[],
  target: Pick<MutantTargetSpec, "examineRegex" | "excludeRegexes">,
): readonly string[] {
  const examine = target.examineRegex ? new RegExp(target.examineRegex) : null
  const excludes = target.excludeRegexes.map(pattern => new RegExp(pattern))
  return rawFileMutants.filter(name => {
    if (examine && !examine.test(name)) return false
    if (excludes.some(regex => regex.test(name))) return false
    return true
  })
}

export function deriveTestTimeoutSeconds(
  baselineTestSeconds: number | null,
  multiplier: number,
  minimumSeconds: number,
): number | null {
  if (baselineTestSeconds === null || !Number.isFinite(baselineTestSeconds) || baselineTestSeconds < 0) {
    return null
  }
  return Math.max(minimumSeconds, Math.ceil(baselineTestSeconds * multiplier))
}

export function extractMutantNames(entries: unknown): readonly string[] {
  if (!Array.isArray(entries)) return []
  return entries
    .map(item => (typeof item === "object" && item !== null && typeof (item as MutantJsonEntry).name === "string"
      ? (item as MutantJsonEntry).name!
      : null))
    .filter((name): name is string => name !== null)
}

export function extractMutantEntries(entries: unknown): readonly MutantJsonEntry[] {
  if (!Array.isArray(entries)) return []
  return entries.filter(
    (item): item is MutantJsonEntry =>
      typeof item === "object" && item !== null && typeof (item as MutantJsonEntry).name === "string",
  )
}

export function selectShardIds(
  discoveredIds: readonly string[],
  shardIndex: number,
  shardCount: number,
): readonly string[] {
  if (shardCount <= 1) return [...discoveredIds]
  return discoveredIds.filter((_, index) => index % shardCount === shardIndex)
}

export function sanitizeMutantsEnv(env: Record<string, string>): Record<string, string> {
  const next: Record<string, string> = {}
  for (const [key, value] of Object.entries(env)) {
    if (key === "NEXTEST_PROFILE") continue
    next[key] = value
  }
  return next
}

export function sanitizeCargoMutantsEnv(env: Record<string, string>): Record<string, string> {
  const next: Record<string, string> = {}
  for (const [key, value] of Object.entries(env)) {
    if (
      key === "NEXTEST_PROFILE" ||
      key === "CI" ||
      key.startsWith("ACTIONS_") ||
      key.startsWith("GITHUB_") ||
      key.startsWith("RUNNER_")
    ) {
      continue
    }
    next[key] = value
  }
  return next
}

function isCanonicalBase64(value: unknown): value is string {
  if (typeof value !== "string" || value.length === 0 || value.length % 4 !== 0) return false
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(value)) return false
  return Buffer.from(value, "base64").toString("base64") === value
}

function hasOnlyKeys(obj: Record<string, unknown>, allowed: ReadonlySet<string>): boolean {
  return Object.keys(obj).every(key => allowed.has(key))
}

function base64ToBytes(value: string): Uint8Array<ArrayBuffer> {
  const buf = Buffer.from(value, "base64")
  const bytes = new Uint8Array(buf.length)
  bytes.set(buf)
  return bytes
}

function decodePemDer(pem: string, label: "PUBLIC KEY" | "PRIVATE KEY"): Uint8Array<ArrayBuffer> {
  const normalized = pem.replaceAll("\r\n", "\n").trim()
  const begin = `-----BEGIN ${label}-----`
  const end = `-----END ${label}-----`
  if (!normalized.startsWith(begin) || !normalized.endsWith(end)) {
    throw new Error(`invalid PEM framing for ${label}`)
  }
  const body = normalized.slice(begin.length, normalized.length - end.length).replace(/\s+/g, "")
  if (!isCanonicalBase64(body)) {
    throw new Error(`invalid base64 payload for ${label}`)
  }
  return base64ToBytes(body)
}

export function sha256Hex(data: string | Uint8Array): string {
  return createHash("sha256").update(data).digest("hex")
}

export async function parseSpkiPublicKeyPem(pem: string): Promise<{
  readonly cryptoKey: CryptoKey
  readonly keyFingerprint: string
  readonly modulusBits: number
  readonly modulusBytes: number
}> {
  const der = decodePemDer(pem, "PUBLIC KEY")
  const cryptoKey = await crypto.subtle.importKey(
    "spki",
    der,
    { name: "RSA-OAEP", hash: "SHA-256" },
    false,
    ["wrapKey"],
  )
  const alg = cryptoKey.algorithm as { readonly modulusLength?: number }
  if (
    typeof alg.modulusLength !== "number" ||
    !Number.isInteger(alg.modulusLength) ||
    alg.modulusLength < MIN_RSA_MODULUS_BITS ||
    alg.modulusLength % 8 !== 0
  ) {
    throw new Error(`RSA public key modulus too small (minimum ${MIN_RSA_MODULUS_BITS} bits)`)
  }
  return {
    cryptoKey,
    keyFingerprint: sha256Hex(der),
    modulusBits: alg.modulusLength,
    modulusBytes: alg.modulusLength / 8,
  }
}

export async function parsePkcs8PrivateKeyPem(pem: string): Promise<CryptoKey> {
  const der = decodePemDer(pem, "PRIVATE KEY")
  return crypto.subtle.importKey(
    "pkcs8",
    der,
    { name: "RSA-OAEP", hash: "SHA-256" },
    false,
    ["unwrapKey"],
  )
}

export async function encryptPrivateReport(
  payload: unknown,
  publicKeyPem: string,
  aad: string,
): Promise<{
  readonly envelope: EncryptedReportEnvelope
  readonly json: string
  readonly sha256: string
  readonly bytes: number
}> {
  const { cryptoKey: rsaPublicKey, keyFingerprint } = await parseSpkiPublicKeyPem(publicKeyPem)
  const aesKey = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, true, ["encrypt"])
  const iv = crypto.getRandomValues(new Uint8Array(12))
  const aadBytes = new TextEncoder().encode(aad)
  const plaintextBytes = new TextEncoder().encode(JSON.stringify(payload))
  const encryptedBuf = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv, additionalData: aadBytes },
    aesKey,
    plaintextBytes,
  )
  const wrappedBuf = await crypto.subtle.wrapKey("raw", aesKey, rsaPublicKey, { name: "RSA-OAEP" })
  const envelope: EncryptedReportEnvelope = {
    format: ENCRYPTED_REPORT_FORMAT,
    alg: ENCRYPTED_REPORT_ALG,
    keyFingerprint,
    aad,
    wrappedKey: Buffer.from(wrappedBuf).toString("base64"),
    iv: Buffer.from(iv).toString("base64"),
    ciphertext: Buffer.from(encryptedBuf).toString("base64"),
  }
  const json = `${JSON.stringify(envelope, null, 2)}\n`
  const bytes = Buffer.byteLength(json, "utf8")
  return {
    envelope,
    json,
    sha256: sha256Hex(json),
    bytes,
  }
}

export async function decryptPrivateReport(
  envelope: EncryptedReportEnvelope,
  privateKeyPem: string,
): Promise<unknown> {
  if (envelope.format !== ENCRYPTED_REPORT_FORMAT || envelope.alg !== ENCRYPTED_REPORT_ALG) {
    throw new Error("unsupported encrypted report format or algorithm")
  }
  const rsaPrivateKey = await parsePkcs8PrivateKeyPem(privateKeyPem)
  const wrappedBytes = base64ToBytes(envelope.wrappedKey)
  const iv = base64ToBytes(envelope.iv)
  const ciphertext = base64ToBytes(envelope.ciphertext)
  const aadBytes = new TextEncoder().encode(envelope.aad)
  const aesKey = await crypto.subtle.unwrapKey(
    "raw",
    wrappedBytes,
    rsaPrivateKey,
    { name: "RSA-OAEP" },
    { name: "AES-GCM", length: 256 },
    false,
    ["decrypt"],
  )
  const decryptedBuf = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv, additionalData: aadBytes },
    aesKey,
    ciphertext,
  )
  return JSON.parse(new TextDecoder().decode(decryptedBuf)) as unknown
}

export function validateEncryptedReportEnvelope(
  raw: unknown,
  expectedMeta: PrivateReportMetadata,
  expectedKeyFingerprint?: string | null,
  expectedAad?: string | null,
  expectedModulusBytes?: number | null,
): string | null {
  if (!isPlainObject(raw)) return "encrypted private report is not a JSON object"
  if (!hasOnlyKeys(raw, ENCRYPTED_ENVELOPE_KEYS)) return "encrypted private report contains unexpected fields"
  if (raw.format !== ENCRYPTED_REPORT_FORMAT) return "encrypted private report has invalid format"
  if (raw.alg !== ENCRYPTED_REPORT_ALG) return "encrypted private report has invalid algorithm"
  if (typeof raw.keyFingerprint !== "string" || raw.keyFingerprint !== expectedMeta.keyFingerprint) {
    return "encrypted private report keyFingerprint mismatch"
  }
  if (expectedKeyFingerprint && raw.keyFingerprint !== expectedKeyFingerprint) {
    return "encrypted private report keyFingerprint does not match repository public key"
  }
  if (typeof raw.aad !== "string" || raw.aad.length === 0) return "encrypted private report missing aad"
  if (expectedAad && raw.aad !== expectedAad) return "encrypted private report aad mismatch"
  if (!isCanonicalBase64(raw.wrappedKey)) return "encrypted private report missing or noncanonical wrappedKey"
  if (!isCanonicalBase64(raw.iv)) return "encrypted private report missing or noncanonical iv"
  if (!isCanonicalBase64(raw.ciphertext)) return "encrypted private report missing or noncanonical ciphertext"
  const wrappedLen = Buffer.from(raw.wrappedKey, "base64").length
  const ivLen = Buffer.from(raw.iv, "base64").length
  const cipherLen = Buffer.from(raw.ciphertext, "base64").length
  if (expectedModulusBytes && wrappedLen !== expectedModulusBytes) {
    return "encrypted private report wrappedKey length does not match repository key modulus"
  }
  if (wrappedLen < MIN_RSA_MODULUS_BITS / 8) return "encrypted private report wrappedKey too short"
  if (ivLen !== 12) return "encrypted private report iv length must be 12 bytes"
  if (cipherLen < 16) return "encrypted private report ciphertext too short"
  return null
}

function safeParseJson<T>(raw: string): T | null {
  try {
    return JSON.parse(raw) as T
  } catch {
    return null
  }
}

export function resolveVerusBinary(env: Record<string, string>): string {
  if (env.VERUS_BIN && env.VERUS_BIN.trim() !== "") return env.VERUS_BIN.trim()
  if (env.VERUS_ROOT && env.VERUS_ROOT.trim() !== "") return join(env.VERUS_ROOT.trim(), "verus")
  return "verus"
}

export function lineColToOffset(source: string, line: number, column: number): number {
  if (!Number.isInteger(line) || line < 1 || !Number.isInteger(column) || column < 1) {
    throw new Error(`invalid line/column position ${line}:${column}`)
  }
  let currentLine = 1
  let offset = 0
  while (currentLine < line) {
    const nl = source.indexOf("\n", offset)
    if (nl === -1) {
      throw new Error(`line ${line} exceeds source line count ${currentLine}`)
    }
    offset = nl + 1
    currentLine += 1
  }
  const lineEnd = source.indexOf("\n", offset)
  const lineLength = (lineEnd === -1 ? source.length : lineEnd + 1) - offset
  const colOffset = column - 1
  if (colOffset > lineLength) {
    throw new Error(`column ${column} exceeds line ${line} length ${lineLength}`)
  }
  return offset + colOffset
}

export function applySpanReplacement(
  source: string,
  span: MutantSpan,
  replacement: string,
): { readonly mutatedSource: string; readonly lineDelta: number } {
  const startOffset = lineColToOffset(source, span.start.line, span.start.column)
  const endOffset = lineColToOffset(source, span.end.line, span.end.column)
  if (endOffset < startOffset) {
    throw new Error(`inverted span ${span.start.line}:${span.start.column}..${span.end.line}:${span.end.column}`)
  }
  const removed = source.slice(startOffset, endOffset)
  const mutatedSource = `${source.slice(0, startOffset)}${replacement}${source.slice(endOffset)}`
  const removedNewlines = (removed.match(/\n/g) ?? []).length
  const addedNewlines = (replacement.match(/\n/g) ?? []).length
  return {
    mutatedSource,
    lineDelta: addedNewlines - removedNewlines,
  }
}

export function parseVerusVersion(output: string): string | null {
  const normalized = output.replaceAll("\r\n", "\n")
  const match = /^\s*Version:\s*(\S+)/m.exec(normalized)
  return match ? match[1]! : null
}

export interface MutantLocation {
  readonly file: string
  readonly line: number
  readonly column: number
  readonly isLetChainOr: boolean
}

export function parseMutantLocation(mutantName: string): MutantLocation | null {
  const match = /^([^:\n]+):(\d+):(\d+): (.*)$/.exec(mutantName)
  if (!match) return null
  const line = Number(match[2])
  const column = Number(match[3])
  if (!Number.isInteger(line) || line <= 0 || !Number.isInteger(column) || column <= 0) return null
  return {
    file: match[1]!.replaceAll("\\", "/"),
    line,
    column,
    isLetChainOr: match[4]!.startsWith("replace && with || in "),
  }
}

export function extractRustCompileDiagnostics(
  logText: string,
  allowedFiles: readonly string[],
  mutantLocation?: MutantLocation | null,
): { readonly errorCodes: readonly string[]; readonly matchedFile: boolean; readonly diagnosticExcerpt: string } {
  const normalized = logText.replaceAll("\r\n", "\n")
  const normalizedAllowed = allowedFiles.map(file => file.replaceAll("\\", "/"))
  const candidateFiles = new Set<string>()
  for (const repoRel of normalizedAllowed) {
    candidateFiles.add(repoRel)
    const crateRel = repoRel.replace(/^crates\/[^/]+\//, "")
    candidateFiles.add(crateRel)
  }
  const blockPattern =
    /^error\[(E\d{4})\]: [^\n]*\n([\s\S]*?)(?=^(?:note|warning|error|help)(?:\[[^\]\n]*\])?: |(?![\s\S]))/gm
  const primaryLocPattern = /^\s*-->\s+([^\n:]+):(\d+):(\d+)(?:\s|$)/
  const matchedEntries: Array<{ readonly code: string; readonly block: string }> = []
  for (const match of normalized.matchAll(blockPattern)) {
    const code = match[1]!
    const body = match[2]!
    const fullBlock = match[0]!.trimEnd()
    const loc = primaryLocPattern.exec(body)
    if (loc && candidateFiles.has(loc[1]!.replaceAll("\\", "/"))) {
      matchedEntries.push({ code, block: fullBlock })
    }
  }
  if (mutantLocation && mutantLocation.isLetChainOr && normalizedAllowed.includes(mutantLocation.file)) {
    const letChainBlockPattern = new RegExp(
      `^error: ${escapeRegExp(LET_CHAIN_OR_ERROR_MESSAGE)}\\n([\\s\\S]*?)(?=^(?:note|warning|error|help)(?:\\[[^\\]\\n]*\\])?: |(?![\\s\\S]))`,
      "gm",
    )
    for (const match of normalized.matchAll(letChainBlockPattern)) {
      const body = match[1]!
      const fullBlock = match[0]!.trimEnd()
      const loc = primaryLocPattern.exec(body)
      if (
        loc &&
        loc[1]!.replaceAll("\\", "/") === mutantLocation.file &&
        Number(loc[2]) === mutantLocation.line &&
        Number(loc[3]) === mutantLocation.column
      ) {
        matchedEntries.push({ code: LET_CHAIN_OR_SYNTHETIC_CODE, block: fullBlock })
      }
    }
  }
  const retainedBlocks: string[] = []
  const codes = new Set<string>()
  let totalLen = 0
  for (const entry of matchedEntries) {
    const sep = retainedBlocks.length > 0 ? 2 : 0
    if (retainedBlocks.length === 0) {
      const sliced = entry.block.slice(0, 4096)
      const headerEnd = sliced.indexOf("\n")
      const slicedBody = headerEnd >= 0 ? sliced.slice(headerEnd + 1) : ""
      if (primaryLocPattern.test(slicedBody)) {
        retainedBlocks.push(sliced)
        codes.add(entry.code)
        totalLen = sliced.length
      }
    } else if (totalLen + sep + entry.block.length <= 4096) {
      retainedBlocks.push(entry.block)
      codes.add(entry.code)
      totalLen += sep + entry.block.length
    }
  }
  return {
    errorCodes: [...codes].sort(),
    matchedFile: retainedBlocks.length > 0,
    diagnosticExcerpt: retainedBlocks.join("\n\n"),
  }
}

export function extractVerusRejectionExcerpt(output: string): string {
  const normalized = output.replaceAll("\r\n", "\n")
  const errorPattern =
    /^error(?:\[[^\]\n]*\])?: ([\s\S]*?)(?=^(?:note|warning|error)(?:\[[^\]\n]*\])?: |(?![\s\S]))/gm
  const summaryPattern = /^verification results:: \d+ verified, \d+ errors?$/gm
  const blocks: string[] = []
  for (const match of normalized.matchAll(errorPattern)) {
    blocks.push(match[0]!.trimEnd())
  }
  const summaryMatches = [...normalized.matchAll(summaryPattern)].map(m => m[0]!)
  const parts = [...blocks]
  for (const summary of summaryMatches) {
    if (!parts.some(part => part.includes(summary))) {
      parts.push(summary)
    }
  }
  return parts.join("\n\n").trim()
}

export function computeCanonicalVerusBounds(
  source: string,
  entries: readonly MutantJsonEntry[],
): ReadonlyMap<string, VerusLineBounds> {
  const bounds = new Map<string, VerusLineBounds>()
  for (const entry of entries) {
    if (!entry.name || !entry.span || typeof entry.replacement !== "string" || !entry.function) {
      continue
    }
    try {
      const { lineDelta } = applySpanReplacement(source, entry.span, entry.replacement)
      bounds.set(entry.name, {
        start: entry.function.span.start.line,
        end: entry.function.span.end.line + lineDelta,
      })
    } catch {
      continue
    }
  }
  return bounds
}

export function parseVerusSummaries(output: string): readonly VerusSummary[] {
  const normalized = output.replaceAll("\r\n", "\n")
  const results: VerusSummary[] = []
  const pattern = /^verification results:: (\d+) verified, (\d+) errors?$/gm
  for (const match of normalized.matchAll(pattern)) {
    results.push({
      verified: Number(match[1]),
      errors: Number(match[2]),
    })
  }
  return results
}

export function checkVerusPostconditionRejection(
  exitCode: number,
  output: string,
  fileName: string,
  allowedStartLine: number,
  allowedEndLine: number,
): boolean {
  if (exitCode !== 1) return false
  const normalized = output.replaceAll("\r\n", "\n")
  const summaries = parseVerusSummaries(normalized)
  if (summaries.length !== 1 || summaries[0]!.errors <= 0) return false
  const errorPattern =
    /^error(?:\[[^\]\n]*\])?: ([\s\S]*?)(?=^(?:note|warning|error)(?:\[[^\]\n]*\])?: |(?![\s\S]))/gm
  const errors: string[] = []
  for (const match of normalized.matchAll(errorPattern)) {
    const body = match[1]!
    if (!body.startsWith("aborting due to ")) {
      errors.push(body)
    }
  }
  if (errors.length === 0) return false
  const locPattern = new RegExp(`^\\s*-->\\s+(?:.*[/\\\\])?${escapeRegExp(fileName)}:(\\d+):\\d+`, "m")
  for (const err of errors) {
    if (!err.startsWith("postcondition not satisfied\n")) return false
    const loc = locPattern.exec(err)
    if (!loc) return false
    const line = Number(loc[1])
    if (!Number.isInteger(line) || line < allowedStartLine || line > allowedEndLine) return false
  }
  return true
}

function parseRustFunctionParts(
  functionSource: string,
  fnName: string,
): { readonly params: string; readonly returnType: string; readonly body: string } {
  const sigMatch = new RegExp(`\\bfn\\s+${escapeRegExp(fnName)}\\s*\\(`).exec(functionSource)
  if (!sigMatch) {
    throw new Error(`could not locate fn ${fnName}( in function span`)
  }
  const openParen = sigMatch.index + sigMatch[0].length - 1
  let depth = 0
  let closeParen = -1
  for (let i = openParen; i < functionSource.length; i += 1) {
    const ch = functionSource[i]
    if (ch === "(") depth += 1
    else if (ch === ")") {
      depth -= 1
      if (depth === 0) {
        closeParen = i
        break
      }
    }
  }
  if (closeParen === -1) {
    throw new Error(`unbalanced parameter list in fn ${fnName}`)
  }
  const params = functionSource.slice(openParen + 1, closeParen).trim()
  const afterParams = functionSource.slice(closeParen + 1)
  const arrowIdx = afterParams.indexOf("->")
  const openBraceIdx = afterParams.indexOf("{")
  if (arrowIdx === -1 || openBraceIdx === -1 || arrowIdx > openBraceIdx) {
    throw new Error(`expected return type and body block in fn ${fnName}`)
  }
  const returnType = afterParams.slice(arrowIdx + 2, openBraceIdx).trim()
  const bodyBlock = afterParams.slice(openBraceIdx).trim()
  if (!bodyBlock.startsWith("{") || !bodyBlock.endsWith("}")) {
    throw new Error(`malformed body block in fn ${fnName}`)
  }
  return { params, returnType, body: bodyBlock }
}

export function buildVerusEquivalenceSource(
  source: string,
  entry: MutantJsonEntry,
  checkIndex: number,
): string {
  if (!entry.span || typeof entry.replacement !== "string" || !entry.function) {
    throw new Error(`mutant entry missing span, replacement, or function metadata: ${entry.name ?? "unknown"}`)
  }
  const fnSpan = entry.function.span
  const fnName = entry.function.function_name
  const { mutatedSource, lineDelta } = applySpanReplacement(source, entry.span, entry.replacement)
  const origStart = lineColToOffset(source, fnSpan.start.line, fnSpan.start.column)
  const origEnd = lineColToOffset(source, fnSpan.end.line, fnSpan.end.column)
  const mutEnd = lineColToOffset(mutatedSource, fnSpan.end.line + lineDelta, fnSpan.end.column)
  const origParts = parseRustFunctionParts(source.slice(origStart, origEnd), fnName)
  const mutParts = parseRustFunctionParts(mutatedSource.slice(origStart, mutEnd), fnName)
  if (/\breturn\b/.test(origParts.body) || /\breturn\b/.test(mutParts.body)) {
    throw new Error(`cannot inline early return in Verus equivalence check for ${fnName}`)
  }
  const checkFn = [
    "",
    "#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r.0 == r.1))]",
    `fn __norn_equiv_check_${checkIndex}(${origParts.params}) -> (${origParts.returnType}, ${origParts.returnType}) {`,
    `    let original: ${origParts.returnType} = ${origParts.body};`,
    `    let mutated: ${origParts.returnType} = ${mutParts.body};`,
    "    (original, mutated)",
    "}",
    "",
  ].join("\n")
  return `${source}${checkFn}`
}

export function buildRawFileListArgs(pkg: string, file: string): readonly [string, ...string[]] {
  return ["cargo", "mutants", "--list", "--json", "--cargo-arg=--locked", "-p", pkg, "-f", file]
}

export function buildListMutantsArgs(
  target: MutantTargetSpec,
  slice?: ShardSliceRef,
): readonly [string, ...string[]] {
  const args: [string, ...string[]] = [
    "cargo",
    "mutants",
    "--list",
    "--json",
    "--cargo-arg=--locked",
    "-p",
    target.package,
    "-f",
    target.file,
  ]
  if (target.examineRegex) {
    args.push("--re", target.examineRegex)
  }
  for (const exclude of target.excludeRegexes) {
    args.push("--exclude-re", exclude)
  }
  if (slice && slice.shardCount > 1) {
    args.push("--shard", `${slice.shardIndex}/${slice.shardCount}`, "--sharding", SHARDING_STRATEGY)
  }
  return args
}

export function buildBaselineBuildArgs(
  target: MutantTargetSpec,
  configPath: string,
): readonly [string, ...string[]] {
  const args: [string, ...string[]] = [
    "cargo",
    "nextest",
    "run",
    "--no-run",
    "--locked",
    "--config-file",
    configPath,
    "--profile",
    NEXTEST_MUTANTS_PROFILE,
  ]
  for (const pkg of target.testPackages) {
    args.push("--package", pkg)
  }
  if (target.cargoFeatures.length > 0) {
    args.push("--features", target.cargoFeatures.join(","))
  }
  for (const cargoTarget of target.cargoTargets) {
    args.push(cargoTarget)
  }
  return args
}

export function buildBaselineTestArgs(
  target: MutantTargetSpec,
  configPath: string,
): readonly [string, ...string[]] {
  const args: [string, ...string[]] = [
    "cargo",
    "nextest",
    "run",
    "--locked",
    "--config-file",
    configPath,
    "--profile",
    NEXTEST_MUTANTS_PROFILE,
    "--no-tests=fail",
  ]
  for (const pkg of target.testPackages) {
    args.push("--package", pkg)
  }
  if (target.cargoFeatures.length > 0) {
    args.push("--features", target.cargoFeatures.join(","))
  }
  for (const cargoTarget of target.cargoTargets) {
    args.push(cargoTarget)
  }
  args.push("-E", target.nextestFilter)
  return args
}

export function buildRunMutantsArgs(
  target: MutantTargetSpec,
  slice: ShardSliceRef,
  outputDir: string,
  derivedTestTimeoutSeconds: number,
  configPath: string,
): readonly [string, ...string[]] {
  const args: [string, ...string[]] = [
    "cargo",
    "mutants",
    "--in-place",
    "--no-times",
    "--colors=never",
    "--baseline=skip",
    "--test-tool=nextest",
    "--timeout",
    String(derivedTestTimeoutSeconds),
    "--build-timeout",
    String(target.buildTimeoutSeconds),
    "--cargo-arg=--locked",
    "--cargo-arg=--config-file",
    `--cargo-arg=${configPath}`,
    "--cargo-arg=--profile",
    `--cargo-arg=${NEXTEST_MUTANTS_PROFILE}`,
    "--output",
    outputDir,
    "-p",
    target.package,
    "-f",
    target.file,
  ]
  if (target.cargoFeatures.length > 0) {
    args.push("--cargo-arg=--features", `--cargo-arg=${target.cargoFeatures.join(",")}`)
  }
  for (const cargoTarget of target.cargoTargets) {
    args.push(`--cargo-arg=${cargoTarget}`)
  }
  if (target.examineRegex) {
    args.push("--re", target.examineRegex)
  }
  for (const exclude of target.excludeRegexes) {
    args.push("--exclude-re", exclude)
  }
  if (slice.shardCount > 1) {
    args.push("--shard", `${slice.shardIndex}/${slice.shardCount}`, "--sharding", SHARDING_STRATEGY)
  }
  for (const pkg of target.testPackages) {
    args.push("--test-package", pkg)
  }
  args.push("--", "--no-tests=fail", "-E", target.nextestFilter)
  return args
}

export function buildVerusArgs(verusBin: string, filePath: string): readonly [string, ...string[]] {
  return [verusBin, ...VERUS_MUTANT_FLAGS, filePath]
}

function isFailureExitCode(
  status: NonNullable<OutcomeEntry["phase_results"]>[number]["process_status"],
  expectedCode: number,
): boolean {
  return (
    typeof status === "object" &&
    status !== null &&
    "Failure" in status &&
    status.Failure === expectedCode
  )
}

export function classifyOutcomes(
  assignedIds: readonly string[],
  outcomes: OutcomesJson | null,
  allowedUnviableFiles: readonly string[],
  readLog?: (logPath: string) => string | null,
): ClassifiedOutcomes {
  const caught: string[] = []
  const missed: string[] = []
  const timeout: string[] = []
  const unviable: string[] = []
  const unviableEvidence: UnviableEvidence[] = []
  const infraErrors: string[] = []
  const duplicateOutcomes: string[] = []
  const unknownOutcomes: string[] = []
  const assignedSet = new Set(assignedIds)
  const seen = new Set<string>()

  for (const entry of outcomes?.outcomes ?? []) {
    if (typeof entry.scenario !== "object" || entry.scenario === null || !entry.scenario.Mutant?.name) {
      continue
    }
    const name = entry.scenario.Mutant.name
    if (seen.has(name)) {
      duplicateOutcomes.push(name)
      continue
    }
    seen.add(name)
    if (!assignedSet.has(name)) {
      unknownOutcomes.push(name)
      continue
    }

    const rawPhases = entry.phase_results
    if (
      rawPhases !== undefined &&
      (!Array.isArray(rawPhases) ||
        !rawPhases.every(phase => isPlainObject(phase) && typeof phase.phase === "string" && phase.phase.trim() !== ""))
    ) {
      infraErrors.push(name)
      continue
    }
    const phases = rawPhases ?? []
    const buildPhases = phases.filter(phase => phase.phase === "Build")
    const testPhases = phases.filter(phase => phase.phase === "Test")
    const buildPhase = buildPhases.length === 1 ? buildPhases[0] : undefined
    const testPhase = testPhases.length === 1 ? testPhases[0] : undefined

    if (entry.summary === "CaughtMutant") {
      if (
        buildPhase?.process_status === "Success" &&
        testPhase &&
        isFailureExitCode(testPhase.process_status, NEXTEST_TEST_RUN_FAILED_CODE)
      ) {
        caught.push(name)
      } else {
        infraErrors.push(name)
      }
    } else if (entry.summary === "MissedMutant") {
      if (buildPhase?.process_status === "Success" && testPhase?.process_status === "Success") {
        missed.push(name)
      } else {
        infraErrors.push(name)
      }
    } else if (entry.summary === "Timeout") {
      timeout.push(name)
    } else if (entry.summary === "Unviable") {
      const logPath = typeof entry.log_path === "string" && entry.log_path.trim() !== "" ? entry.log_path : null
      const logText = logPath && readLog ? readLog(logPath) : null
      const diag =
        logText !== null ? extractRustCompileDiagnostics(logText, allowedUnviableFiles, parseMutantLocation(name)) : null
      if (
        buildPhase &&
        testPhases.length === 0 &&
        isFailureExitCode(buildPhase.process_status, CARGO_COMPILE_FAILED_CODE) &&
        diag !== null &&
        diag.errorCodes.length > 0 &&
        diag.matchedFile
      ) {
        unviable.push(name)
        unviableEvidence.push({
          id: name,
          logPath,
          errorCodes: diag.errorCodes,
          matchedFile: diag.matchedFile,
          diagnosticExcerpt: diag.diagnosticExcerpt,
        })
      } else {
        infraErrors.push(name)
      }
    } else {
      infraErrors.push(name)
    }
  }

  const untested = assignedIds.filter(id => !seen.has(id))
  return {
    caughtIds: caught,
    missedIds: missed,
    timeoutIds: timeout,
    unviableIds: unviable,
    unviableEvidence,
    infraErrorIds: infraErrors,
    duplicateOutcomeIds: duplicateOutcomes,
    unknownOutcomeIds: unknownOutcomes,
    untestedIds: untested,
  }
}

export function evaluateRequiredCaught(
  rules: readonly RequiredCaughtRule[],
  caughtIds: readonly string[],
): readonly RequiredCaughtResult[] {
  return rules.map(rule => {
    const regex = new RegExp(rule.pattern)
    return {
      label: rule.label,
      pattern: rule.pattern,
      matched: caughtIds.some(id => regex.test(id)),
    }
  })
}

function sameStringArray(a: readonly string[], b: readonly string[]): boolean {
  return a.length === b.length && a.every((item, idx) => item === b[idx])
}

export interface SliceValidationSummary {
  readonly publicErrors: readonly string[]
  readonly privateErrors: readonly string[]
  readonly hasStructuralError: boolean
  readonly unviableEvidenceValidCount: number
  readonly verusKillEvidenceValidCount: number
  readonly equivalentEvidenceValidCount: number
}

export function validateSliceDetails(
  slice: SliceManifest,
  expectedTarget: MutantTargetSpec,
  equivalentMutants: readonly EquivalentMutantSpec[] = EQUIVALENT_MUTANTS,
  canonicalVerusBounds?: ReadonlyMap<string, VerusLineBounds> | null,
): SliceValidationSummary {
  const publicErrors: string[] = []
  const privateErrors: string[] = []
  const pushBoth = (msg: string) => {
    publicErrors.push(msg)
    privateErrors.push(msg)
  }
  const tag = `${slice.targetId} (${slice.shardIndex}/${slice.shardCount})`

  if (slice.mode !== expectedTarget.mode) {
    pushBoth(`${tag}: mode '${slice.mode}' != expected '${expectedTarget.mode}'`)
  }
  if (slice.package !== expectedTarget.package || slice.file !== expectedTarget.file) {
    pushBoth(`${tag}: target identity mismatch`)
  }
  if (slice.examineRegex !== expectedTarget.examineRegex) {
    pushBoth(`${tag}: examineRegex mismatch`)
  }
  if (!sameStringArray(slice.excludeRegexes, expectedTarget.excludeRegexes)) {
    pushBoth(`${tag}: excludeRegexes mismatch`)
  }
  if (slice.shardCount !== expectedTarget.shardCount) {
    pushBoth(`${tag}: shardCount ${slice.shardCount} != expected ${expectedTarget.shardCount}`)
  }
  if (slice.shardIndex < 0 || slice.shardIndex >= expectedTarget.shardCount) {
    pushBoth(`${tag}: shardIndex out of range`)
  }
  const expectedSharding = expectedTarget.shardCount > 1 ? SHARDING_STRATEGY : "single"
  if (slice.sharding !== expectedSharding) {
    pushBoth(`${tag}: sharding '${slice.sharding}' != expected '${expectedSharding}'`)
  }
  if (!sameStringArray(slice.testPackages, expectedTarget.testPackages)) {
    pushBoth(`${tag}: testPackages mismatch`)
  }
  if (!sameStringArray(slice.cargoFeatures, expectedTarget.cargoFeatures)) {
    pushBoth(`${tag}: cargoFeatures mismatch`)
  }
  if (!sameStringArray(slice.cargoTargets, expectedTarget.cargoTargets)) {
    pushBoth(`${tag}: cargoTargets mismatch`)
  }
  if (expectedTarget.mode === "nextest") {
    if (slice.nextestProfile !== NEXTEST_MUTANTS_PROFILE) {
      pushBoth(`${tag}: nextestProfile '${slice.nextestProfile}' != expected '${NEXTEST_MUTANTS_PROFILE}'`)
    }
    if (slice.nextestConfig !== NEXTEST_MUTANTS_CONFIG_REL) {
      pushBoth(`${tag}: nextestConfig '${slice.nextestConfig}' != expected '${NEXTEST_MUTANTS_CONFIG_REL}'`)
    }
    if (slice.nextestFilter !== expectedTarget.nextestFilter) {
      pushBoth(`${tag}: nextestFilter mismatch`)
    }
  } else {
    if (slice.nextestProfile !== null || slice.nextestConfig !== null || slice.nextestFilter !== "") {
      pushBoth(`${tag}: verus target must not carry nextest profile/config/filter`)
    }
  }
  if (slice.timeoutMultiplier !== expectedTarget.timeoutMultiplier) {
    pushBoth(`${tag}: timeoutMultiplier mismatch`)
  }
  if (slice.minimumTestTimeoutSeconds !== expectedTarget.minimumTestTimeoutSeconds) {
    pushBoth(`${tag}: minimumTestTimeoutSeconds mismatch`)
  }
  if (slice.buildTimeoutSeconds !== expectedTarget.buildTimeoutSeconds) {
    pushBoth(`${tag}: buildTimeoutSeconds mismatch`)
  }

  if (slice.discoveredIds.length <= 0) {
    pushBoth(`${tag}: discovered 0 mutants`)
  }
  if (new Set(slice.discoveredIds).size !== slice.discoveredIds.length) {
    pushBoth(`${tag}: duplicate entries in discovered inventory`)
  }
  if (new Set(slice.assignedIds).size !== slice.assignedIds.length) {
    pushBoth(`${tag}: duplicate entries in assigned inventory`)
  }
  const discoveredSet = new Set(slice.discoveredIds)
  let unassignedFromDiscovered = 0
  for (const id of slice.assignedIds) {
    if (!discoveredSet.has(id)) {
      unassignedFromDiscovered += 1
      privateErrors.push(`${tag}: assigned mutant not in discoveredIds (${id})`)
    }
  }
  if (unassignedFromDiscovered > 0) {
    publicErrors.push(`${tag}: ${unassignedFromDiscovered} assigned mutant(s) not in discovered inventory`)
  }
  const expectedAssigned = selectShardIds(slice.discoveredIds, slice.shardIndex, slice.shardCount)
  if (!sameStringArray([...slice.assignedIds].sort(), [...expectedAssigned].sort())) {
    pushBoth(`${tag}: assigned mutants do not match deterministic ${expectedSharding} shard partition`)
  }

  const buckets = [
    slice.caughtIds,
    slice.verusKilledIds,
    slice.missedIds,
    slice.timeoutIds,
    slice.unviableIds,
    slice.infraErrorIds,
    slice.untestedIds,
  ]
  const classifiedSet = new Set<string>()
  let duplicateClassified = false
  for (const bucket of buckets) {
    for (const id of bucket) {
      if (classifiedSet.has(id)) duplicateClassified = true
      classifiedSet.add(id)
    }
  }
  if (duplicateClassified) {
    pushBoth(`${tag}: mutant appears in multiple outcome buckets`)
  }
  if (slice.duplicateOutcomeIds.length > 0) {
    publicErrors.push(`${tag}: ${slice.duplicateOutcomeIds.length} duplicate mutant outcome(s) in outcomes.json`)
    privateErrors.push(`${tag}: duplicate outcomes: ${slice.duplicateOutcomeIds.join(", ")}`)
  }
  if (slice.unknownOutcomeIds.length > 0) {
    publicErrors.push(`${tag}: ${slice.unknownOutcomeIds.length} unknown mutant outcome(s) in outcomes.json`)
    privateErrors.push(`${tag}: unknown outcomes: ${slice.unknownOutcomeIds.join(", ")}`)
  }
  const assignedSet = new Set(slice.assignedIds)
  if (
    classifiedSet.size !== assignedSet.size ||
    slice.assignedIds.some(id => !classifiedSet.has(id))
  ) {
    pushBoth(`${tag}: classified mutant count (${classifiedSet.size}) != assigned count (${assignedSet.size})`)
  }

  if (slice.baseline.summary !== "Success") {
    pushBoth(`${tag}: clean baseline ended ${slice.baseline.summary}`)
  }
  let unviableEvidenceValidCount = 0
  let verusKillEvidenceValidCount = 0
  let equivalentEvidenceValidCount = 0
  if (expectedTarget.mode === "nextest") {
    if (slice.baseline.buildExitCode !== 0) {
      pushBoth(`${tag}: clean baseline buildExitCode (${slice.baseline.buildExitCode}) != 0`)
    }
    if (slice.verusKilledIds.length > 0 || slice.verusKillEvidence.length > 0) {
      pushBoth(`${tag}: nextest slice must not report Verus kills or evidence`)
    }
    if (slice.equivalentVerifiedIds.length > 0 || slice.equivalentEvidence.length > 0) {
      pushBoth(`${tag}: nextest slice must not report Verus equivalence evidence`)
    }
    const allowedUnviableFiles = [expectedTarget.file, ...expectedTarget.unviableDiagnosticFiles]
    const unviableEvMap = new Map(slice.unviableEvidence.map(ev => [ev.id, ev]))
    if (unviableEvMap.size !== slice.unviableEvidence.length || slice.unviableEvidence.length !== slice.unviableIds.length) {
      pushBoth(`${tag}: unviable evidence count does not match unviable count 1-to-1`)
    }
    let badUnviableCount = 0
    for (const id of slice.unviableIds) {
      const ev = unviableEvMap.get(id)
      if (
        !ev ||
        ev.matchedFile !== true ||
        typeof ev.logPath !== "string" ||
        ev.logPath.trim() === "" ||
        typeof ev.diagnosticExcerpt !== "string" ||
        ev.diagnosticExcerpt.trim() === ""
      ) {
        badUnviableCount += 1
        privateErrors.push(`${tag}: unviable mutant '${id}' lacks complete retained rustc diagnostic evidence`)
        continue
      }
      const parsed = extractRustCompileDiagnostics(
        ev.diagnosticExcerpt,
        allowedUnviableFiles,
        parseMutantLocation(id),
      )
      if (
        !parsed.matchedFile ||
        parsed.errorCodes.length === 0 ||
        !sameStringArray(parsed.errorCodes, [...ev.errorCodes].sort())
      ) {
        badUnviableCount += 1
        privateErrors.push(
          `${tag}: unviable mutant '${id}' lacks same-diagnostic rustc error[E####] or exact let-chain-or diagnostic`,
        )
        continue
      }
      unviableEvidenceValidCount += 1
    }
    if (badUnviableCount > 0) {
      publicErrors.push(
        `${tag}: ${badUnviableCount} unviable mutant(s) lacked valid rustc diagnostic evidence (details in encrypted private report)`,
      )
    }
  } else {
    if (slice.baseline.verusVerifiedCount === null || slice.baseline.verusVerifiedCount <= 0) {
      pushBoth(`${tag}: missing positive clean baseline Verus verified count`)
    }
    if (slice.verusVersion !== VERUS_VERSION) {
      pushBoth(`${tag}: verusVersion '${slice.verusVersion}' != pinned '${VERUS_VERSION}'`)
    }
    if (slice.caughtIds.length > 0) {
      pushBoth(`${tag}: verus slice must report contract kills in verusKilledCount, not caughtCount`)
    }
    if (slice.unviableIds.length > 0 || slice.unviableEvidence.length > 0) {
      pushBoth(`${tag}: verus slice must not classify mutants as unviable`)
    }
    const killEvMap = new Map(slice.verusKillEvidence.map(ev => [ev.id, ev]))
    if (killEvMap.size !== slice.verusKillEvidence.length || slice.verusKillEvidence.length !== slice.verusKilledIds.length) {
      pushBoth(`${tag}: Verus kill evidence count does not match verusKilledCount 1-to-1`)
    }
    const targetFileName = basename(expectedTarget.file)
    let badKillCount = 0
    for (const id of slice.verusKilledIds) {
      const ev = killEvMap.get(id)
      if (!ev) {
        badKillCount += 1
        privateErrors.push(`${tag}: missing Verus kill evidence for '${id}'`)
        continue
      }
      const canonicalBounds = canonicalVerusBounds ? canonicalVerusBounds.get(id) : undefined
      if (canonicalVerusBounds && !canonicalBounds) {
        badKillCount += 1
        privateErrors.push(`${tag}: missing canonical Verus function bounds for '${id}'`)
        continue
      }
      if (
        canonicalBounds &&
        (ev.allowedStartLine !== canonicalBounds.start || ev.allowedEndLine !== canonicalBounds.end)
      ) {
        badKillCount += 1
        privateErrors.push(
          `${tag}: Verus kill bounds ${ev.allowedStartLine}..${ev.allowedEndLine} != canonical ${canonicalBounds.start}..${canonicalBounds.end} for '${id}'`,
        )
        continue
      }
      const startBound = canonicalBounds ? canonicalBounds.start : ev.allowedStartLine
      const endBound = canonicalBounds ? canonicalBounds.end : ev.allowedEndLine
      const summaries = parseVerusSummaries(ev.outputExcerpt)
      if (
        startBound < 1 ||
        endBound < startBound ||
        summaries.length !== 1 ||
        summaries[0]!.verified !== ev.verified ||
        summaries[0]!.errors !== ev.errors ||
        ev.errors <= 0 ||
        !checkVerusPostconditionRejection(ev.exitCode, ev.outputExcerpt, targetFileName, startBound, endBound)
      ) {
        badKillCount += 1
        privateErrors.push(`${tag}: invalid Verus postcondition rejection evidence for '${id}'`)
        continue
      }
      verusKillEvidenceValidCount += 1
    }
    if (badKillCount > 0) {
      publicErrors.push(
        `${tag}: ${badKillCount} Verus kill(s) lacked valid postcondition rejection evidence (details in encrypted private report)`,
      )
    }
    if (slice.shardIndex === 0) {
      const expectedEquivalents = equivalentMutants
        .filter(item => item.file === expectedTarget.file)
        .map(item => item.name)
        .sort()
      if (!sameStringArray([...slice.equivalentVerifiedIds].sort(), expectedEquivalents)) {
        pushBoth(
          `${tag}: verified equivalent count (${slice.equivalentVerifiedIds.length}) does not match declared EQUIVALENT_MUTANTS (${expectedEquivalents.length}); update EQUIVALENT_MUTANTS in scripts/ci/mutants.ts`,
        )
      }
      const equivEvMap = new Map(slice.equivalentEvidence.map(ev => [ev.name, ev]))
      if (
        equivEvMap.size !== slice.equivalentEvidence.length ||
        slice.equivalentEvidence.length !== slice.equivalentVerifiedIds.length
      ) {
        pushBoth(`${tag}: Verus equivalence evidence count does not match equivalentVerifiedCount 1-to-1`)
      }
      let badEquivCount = 0
      for (const name of slice.equivalentVerifiedIds) {
        const ev = equivEvMap.get(name)
        if (
          !ev ||
          ev.exitCode !== 0 ||
          ev.errors !== 0 ||
          slice.baseline.verusVerifiedCount === null ||
          ev.verified !== slice.baseline.verusVerifiedCount + 1
        ) {
          badEquivCount += 1
          privateErrors.push(`${tag}: invalid Verus equivalence evidence for '${name}'`)
          continue
        }
        equivalentEvidenceValidCount += 1
      }
      if (badEquivCount > 0) {
        publicErrors.push(
          `${tag}: ${badEquivCount} declared equivalent mutant(s) lacked valid Verus proof evidence (details in encrypted private report)`,
        )
      }
    }
  }
  if (slice.baseline.testExitCode !== 0) {
    pushBoth(`${tag}: clean baseline testExitCode (${slice.baseline.testExitCode}) != 0`)
  }
  if (slice.baseline.testSeconds === null) {
    pushBoth(`${tag}: missing measured clean baseline test duration`)
  } else {
    const expectedTimeout = deriveTestTimeoutSeconds(
      slice.baseline.testSeconds,
      expectedTarget.timeoutMultiplier,
      expectedTarget.minimumTestTimeoutSeconds,
    )
    if (slice.derivedTestTimeoutSeconds !== expectedTimeout) {
      pushBoth(
        `${tag}: derivedTestTimeoutSeconds (${slice.derivedTestTimeoutSeconds}) != expected (${expectedTimeout})`,
      )
    }
  }

  const hasStructuralError = publicErrors.length > 0

  if (slice.deadlineExceeded) {
    pushBoth(`${tag}: soft shard deadline exceeded`)
  }
  if (slice.untestedIds.length > 0) {
    pushBoth(`${tag}: ${slice.untestedIds.length} assigned mutant(s) were not tested`)
  }
  if (slice.infraErrorIds.length > 0) {
    pushBoth(`${tag}: ${slice.infraErrorIds.length} mutant(s) failed with non-compile/non-test or non-postcondition status`)
  }
  if (slice.timeoutIds.length > 0) {
    pushBoth(`${tag}: ${slice.timeoutIds.length} timed-out mutant(s)`)
  }
  if (slice.missedIds.length > 0) {
    pushBoth(`${tag}: ${slice.missedIds.length} survived mutant(s)`)
  }
  if (expectedTarget.mode === "nextest" && slice.assignedIds.length > 0 && slice.caughtIds.length === 0) {
    pushBoth(`${tag}: 0 mutants caught (cannot verify tests executed on viable mutants)`)
  }
  if (expectedTarget.mode === "verus" && slice.assignedIds.length > 0 && slice.verusKilledIds.length === 0) {
    pushBoth(`${tag}: 0 mutants killed by Verus`)
  }

  const recomputedRequired = evaluateRequiredCaught(expectedTarget.requiredCaught, slice.caughtIds)
  let missingRequiredCount = 0
  for (const req of recomputedRequired) {
    if (!req.matched) {
      missingRequiredCount += 1
      privateErrors.push(`${tag}: missing required caught mutant (${req.label})`)
    }
  }
  if (missingRequiredCount > 0) {
    publicErrors.push(
      `${tag}: ${missingRequiredCount} required caught check(s) failed (details in encrypted private report)`,
    )
  }

  if (!slice.workingTreeCleanAfter) {
    pushBoth(`${tag}: working tree dirty after run`)
  }
  if (slice.exitCode !== 0 && publicErrors.length === 0) {
    pushBoth(`${tag}: slice runner exited ${slice.exitCode}`)
  }

  return {
    publicErrors,
    privateErrors,
    hasStructuralError,
    unviableEvidenceValidCount,
    verusKillEvidenceValidCount,
    equivalentEvidenceValidCount,
  }
}

export function validateSliceAgainstRegistry(
  slice: SliceManifest,
  expectedTarget: MutantTargetSpec,
  equivalentMutants: readonly EquivalentMutantSpec[] = EQUIVALENT_MUTANTS,
  canonicalVerusBounds?: ReadonlyMap<string, VerusLineBounds> | null,
): readonly string[] {
  return validateSliceDetails(slice, expectedTarget, equivalentMutants, canonicalVerusBounds).publicErrors
}

export function toPublicSliceManifest(
  slice: SliceManifest,
  expectedTarget: MutantTargetSpec,
  extraPublicErrorCodes: readonly PublicSliceErrorCode[] = [],
  equivalentMutants: readonly EquivalentMutantSpec[] = EQUIVALENT_MUTANTS,
  canonicalVerusBounds?: ReadonlyMap<string, VerusLineBounds> | null,
): { readonly publicSlice: PublicSliceManifest; readonly privateErrors: readonly string[] } {
  const checked = validateSliceDetails(slice, expectedTarget, equivalentMutants, canonicalVerusBounds)
  const requiredCaughtResults = evaluateRequiredCaught(expectedTarget.requiredCaught, slice.caughtIds)
  const requiredCaughtOk = requiredCaughtResults.every(item => item.matched)
  const codeSet = new Set<PublicSliceErrorCode>(extraPublicErrorCodes)
  if (slice.duplicateOutcomeIds.length > 0) codeSet.add("duplicate_outcomes")
  if (slice.unknownOutcomeIds.length > 0) codeSet.add("unknown_outcomes")
  if (slice.baseline.summary !== "Success" || slice.baseline.testExitCode !== 0 || slice.baseline.testSeconds === null) {
    codeSet.add("baseline_failed")
  }
  if (expectedTarget.mode === "nextest" && checked.unviableEvidenceValidCount !== slice.unviableIds.length) {
    codeSet.add("unviable_evidence_invalid")
  }
  if (expectedTarget.mode === "verus") {
    if (slice.verusVersion !== VERUS_VERSION) codeSet.add("verus_version_mismatch")
    if (checked.verusKillEvidenceValidCount !== slice.verusKilledIds.length) {
      codeSet.add("verus_kill_evidence_invalid")
    }
    if (slice.shardIndex === 0) {
      const expectedEquivCount = equivalentMutants.filter(item => item.file === expectedTarget.file).length
      if (slice.equivalentVerifiedIds.length !== expectedEquivCount) codeSet.add("equivalent_count_mismatch")
      if (checked.equivalentEvidenceValidCount !== slice.equivalentVerifiedIds.length) {
        codeSet.add("equivalent_proof_failed")
      }
    }
  }
  if (slice.deadlineExceeded) codeSet.add("deadline_exceeded")
  if (slice.untestedIds.length > 0) codeSet.add("untested_mutants")
  if (slice.infraErrorIds.length > 0) codeSet.add("infra_errors")
  if (slice.timeoutIds.length > 0) codeSet.add("timeout_mutants")
  if (slice.missedIds.length > 0) codeSet.add("survived_mutants")
  if (
    (expectedTarget.mode === "nextest" && slice.assignedIds.length > 0 && slice.caughtIds.length === 0) ||
    (expectedTarget.mode === "verus" && slice.assignedIds.length > 0 && slice.verusKilledIds.length === 0)
  ) {
    codeSet.add("zero_caught")
  }
  if (!requiredCaughtOk) codeSet.add("required_caught_failed")
  if (!slice.workingTreeCleanAfter) codeSet.add("working_tree_dirty")
  const hasNonSurvivorCode = [...codeSet].some(code => !SURVIVOR_ONLY_PUBLIC_ERROR_CODES.has(code))
  if (checked.hasStructuralError && !hasNonSurvivorCode) codeSet.add("count_invariant_failed")
  if (slice.exitCode !== 0) {
    const allowedSurvivorExit =
      slice.missedIds.length > 0 && (expectedTarget.mode === "nextest" ? slice.exitCode === 2 : slice.exitCode === 1)
    if (!allowedSurvivorExit && !hasNonSurvivorCode && !codeSet.has("count_invariant_failed")) {
      codeSet.add("slice_exited_nonzero")
    }
  }
  return {
    publicSlice: {
      targetId: slice.targetId,
      mode: slice.mode,
      package: slice.package,
      shardIndex: slice.shardIndex,
      shardCount: slice.shardCount,
      sharding: slice.sharding,
      timeoutMultiplier: slice.timeoutMultiplier,
      minimumTestTimeoutSeconds: slice.minimumTestTimeoutSeconds,
      buildTimeoutSeconds: slice.buildTimeoutSeconds,
      discoveredCount: slice.discoveredIds.length,
      assignedCount: slice.assignedIds.length,
      caughtCount: slice.caughtIds.length,
      verusKilledCount: slice.verusKilledIds.length,
      verusKillEvidenceValidCount: checked.verusKillEvidenceValidCount,
      equivalentVerifiedCount: slice.equivalentVerifiedIds.length,
      equivalentEvidenceValidCount: checked.equivalentEvidenceValidCount,
      missedCount: slice.missedIds.length,
      timeoutCount: slice.timeoutIds.length,
      unviableCount: slice.unviableIds.length,
      unviableEvidenceValidCount: checked.unviableEvidenceValidCount,
      infraErrorCount: slice.infraErrorIds.length,
      duplicateOutcomeCount: slice.duplicateOutcomeIds.length,
      unknownOutcomeCount: slice.unknownOutcomeIds.length,
      untestedCount: slice.untestedIds.length,
      baseline: slice.baseline,
      derivedTestTimeoutSeconds: slice.derivedTestTimeoutSeconds,
      requiredCaughtOk,
      workingTreeCleanAfter: slice.workingTreeCleanAfter,
      deadlineExceeded: slice.deadlineExceeded,
      exitCode: slice.exitCode,
      cargoMutantsVersion: slice.cargoMutantsVersion === CARGO_MUTANTS_VERSION ? CARGO_MUTANTS_VERSION : null,
      verusVersion: slice.verusVersion === VERUS_VERSION ? VERUS_VERSION : null,
      publicErrorCodes: [...codeSet].sort(),
    },
    privateErrors: checked.privateErrors,
  }
}

function safeNonNegInt(value: unknown): number {
  return typeof value === "number" && Number.isInteger(value) && value >= 0 ? value : 0
}

function validatePublicSliceTestingState(
  slice: PublicSliceManifest,
  expectedTarget: MutantTargetSpec,
  equivalentMutants: readonly EquivalentMutantSpec[] = EQUIVALENT_MUTANTS,
  expectedCounts?: { readonly discoveredCount: number; readonly assignedCount: number } | null,
): { readonly errors: readonly string[]; readonly testingIncomplete: boolean } {
  const errors: string[] = []
  let testingIncomplete = false
  const addError = (msg: string, incomplete = true): void => {
    errors.push(msg)
    if (incomplete) testingIncomplete = true
  }
  const idxLabel =
    isPlainObject(slice) && typeof slice.shardIndex === "number" && Number.isInteger(slice.shardIndex)
      ? String(slice.shardIndex)
      : "?"
  const countLabel =
    isPlainObject(slice) && typeof slice.shardCount === "number" && Number.isInteger(slice.shardCount)
      ? String(slice.shardCount)
      : "?"
  const tag = `${expectedTarget.id} (${idxLabel}/${countLabel})`

  if (!isPlainObject(slice) || !hasOnlyKeys(slice as unknown as Record<string, unknown>, PUBLIC_SLICE_MANIFEST_KEYS)) {
    addError(`${tag}: slice manifest contains unexpected fields`)
  }
  if (!isPlainObject(slice)) {
    return { errors, testingIncomplete: true }
  }
  if (slice.mode !== expectedTarget.mode) {
    addError(`${tag}: mode mismatch`)
  }
  if (slice.package !== expectedTarget.package) {
    addError(`${tag}: package mismatch`)
  }
  if (slice.shardCount !== expectedTarget.shardCount) {
    addError(`${tag}: shardCount mismatch`)
  }
  if (typeof slice.shardIndex !== "number" || !Number.isInteger(slice.shardIndex) || slice.shardIndex < 0 || slice.shardIndex >= expectedTarget.shardCount) {
    addError(`${tag}: shardIndex out of range`)
  }
  const expectedSharding = expectedTarget.shardCount > 1 ? SHARDING_STRATEGY : "single"
  if (slice.sharding !== expectedSharding) {
    addError(`${tag}: sharding mismatch`)
  }
  if (slice.timeoutMultiplier !== expectedTarget.timeoutMultiplier) {
    addError(`${tag}: timeoutMultiplier mismatch`)
  }
  if (slice.minimumTestTimeoutSeconds !== expectedTarget.minimumTestTimeoutSeconds) {
    addError(`${tag}: minimumTestTimeoutSeconds mismatch`)
  }
  if (slice.buildTimeoutSeconds !== expectedTarget.buildTimeoutSeconds) {
    addError(`${tag}: buildTimeoutSeconds mismatch`)
  }
  if (slice.cargoMutantsVersion !== null && slice.cargoMutantsVersion !== CARGO_MUTANTS_VERSION) {
    addError(`${tag}: invalid cargoMutantsVersion`)
  }
  if (slice.verusVersion !== null && slice.verusVersion !== VERUS_VERSION) {
    addError(`${tag}: invalid verusVersion`)
  }

  const countFields = [
    slice.discoveredCount,
    slice.assignedCount,
    slice.caughtCount,
    slice.verusKilledCount,
    slice.verusKillEvidenceValidCount,
    slice.equivalentVerifiedCount,
    slice.equivalentEvidenceValidCount,
    slice.missedCount,
    slice.timeoutCount,
    slice.unviableCount,
    slice.unviableEvidenceValidCount,
    slice.infraErrorCount,
    slice.duplicateOutcomeCount,
    slice.unknownOutcomeCount,
    slice.untestedCount,
  ]
  const countsValid = countFields.every(v => typeof v === "number" && Number.isInteger(v) && v >= 0)
  if (!countsValid) {
    addError(`${tag}: invalid negative or non-integer mutant count`)
  }
  if (typeof slice.workingTreeCleanAfter !== "boolean") {
    addError(`${tag}: missing boolean workingTreeCleanAfter`)
  }
  if (typeof slice.deadlineExceeded !== "boolean") {
    addError(`${tag}: missing boolean deadlineExceeded`)
  }
  if (typeof slice.requiredCaughtOk !== "boolean") {
    addError(`${tag}: missing boolean requiredCaughtOk`)
  }
  if (typeof slice.exitCode !== "number" || !Number.isInteger(slice.exitCode)) {
    addError(`${tag}: invalid integer exitCode`)
  }
  const discoveredCount = safeNonNegInt(slice.discoveredCount)
  const assignedCount = safeNonNegInt(slice.assignedCount)
  const caughtCount = safeNonNegInt(slice.caughtCount)
  const verusKilledCount = safeNonNegInt(slice.verusKilledCount)
  const verusKillEvidenceValidCount = safeNonNegInt(slice.verusKillEvidenceValidCount)
  const equivalentVerifiedCount = safeNonNegInt(slice.equivalentVerifiedCount)
  const equivalentEvidenceValidCount = safeNonNegInt(slice.equivalentEvidenceValidCount)
  const missedCount = safeNonNegInt(slice.missedCount)
  const timeoutCount = safeNonNegInt(slice.timeoutCount)
  const unviableCount = safeNonNegInt(slice.unviableCount)
  const unviableEvidenceValidCount = safeNonNegInt(slice.unviableEvidenceValidCount)
  const infraErrorCount = safeNonNegInt(slice.infraErrorCount)
  const duplicateOutcomeCount = safeNonNegInt(slice.duplicateOutcomeCount)
  const unknownOutcomeCount = safeNonNegInt(slice.unknownOutcomeCount)
  const untestedCount = safeNonNegInt(slice.untestedCount)

  if (!Array.isArray(slice.publicErrorCodes)) {
    addError(`${tag}: missing publicErrorCodes array`)
  } else {
    let invalidCodeCount = 0
    for (const code of slice.publicErrorCodes) {
      if (typeof code !== "string" || !PUBLIC_SLICE_ERROR_CODE_SET.has(code)) {
        invalidCodeCount += 1
      } else {
        const survivorOnly = countsValid && missedCount > 0 && SURVIVOR_ONLY_PUBLIC_ERROR_CODES.has(code)
        addError(`${tag}: reported error code '${code}'`, !survivorOnly)
      }
    }
    if (invalidCodeCount > 0) {
      addError(`${tag}: ${invalidCodeCount} unrecognized publicErrorCode(s)`)
    }
  }

  if (countsValid) {
    if (discoveredCount <= 0) {
      addError(`${tag}: discovered 0 mutants`)
    }
    if (expectedCounts) {
      if (discoveredCount !== expectedCounts.discoveredCount) {
        addError(`${tag}: discoveredCount (${discoveredCount}) != canonical (${expectedCounts.discoveredCount})`)
      }
      if (assignedCount !== expectedCounts.assignedCount) {
        addError(`${tag}: assignedCount (${assignedCount}) != canonical (${expectedCounts.assignedCount})`)
      }
    }
    const classifiedTotal =
      caughtCount +
      verusKilledCount +
      missedCount +
      timeoutCount +
      unviableCount +
      infraErrorCount +
      untestedCount
    if (classifiedTotal !== assignedCount) {
      addError(`${tag}: classified mutant count (${classifiedTotal}) != assignedCount (${assignedCount})`)
    }
    if (duplicateOutcomeCount > 0) {
      addError(`${tag}: ${duplicateOutcomeCount} duplicate mutant outcome(s)`)
    }
    if (unknownOutcomeCount > 0) {
      addError(`${tag}: ${unknownOutcomeCount} unknown mutant outcome(s)`)
    }
  }
  const baseline = slice.baseline
  if (!isPlainObject(baseline) || !hasOnlyKeys(baseline as unknown as Record<string, unknown>, BASELINE_METRICS_KEYS)) {
    addError(`${tag}: missing or malformed baseline metrics`)
  } else {
    if (baseline.summary !== "Success") {
      addError(`${tag}: clean baseline did not succeed`)
    }
    if (expectedTarget.mode === "nextest") {
      if (typeof baseline.buildExitCode !== "number" || baseline.buildExitCode !== 0) {
        addError(`${tag}: clean baseline buildExitCode != 0`)
      }
      if (typeof baseline.buildSeconds !== "number" || !Number.isFinite(baseline.buildSeconds) || baseline.buildSeconds < 0) {
        addError(`${tag}: missing finite clean baseline build duration`)
      }
      if (verusKilledCount > 0 || verusKillEvidenceValidCount > 0) {
        addError(`${tag}: nextest slice must not report Verus kills`)
      }
      if (equivalentVerifiedCount > 0 || equivalentEvidenceValidCount > 0) {
        addError(`${tag}: nextest slice must not report Verus equivalence evidence`)
      }
      if (countsValid && unviableEvidenceValidCount !== unviableCount) {
        addError(
          `${tag}: validated unviable evidence (${unviableEvidenceValidCount}) != unviableCount (${unviableCount})`,
        )
      }
    } else {
      if (
        typeof baseline.verusVerifiedCount !== "number" ||
        !Number.isInteger(baseline.verusVerifiedCount) ||
        baseline.verusVerifiedCount <= 0
      ) {
        addError(`${tag}: missing positive clean baseline Verus verified count`)
      }
      if (slice.verusVersion !== VERUS_VERSION) {
        addError(`${tag}: verusVersion mismatch`)
      }
      if (caughtCount > 0) {
        addError(`${tag}: verus slice must report contract kills in verusKilledCount, not caughtCount`)
      }
      if (unviableCount > 0 || unviableEvidenceValidCount > 0) {
        addError(`${tag}: verus slice must not classify mutants as unviable`)
      }
      if (countsValid && verusKillEvidenceValidCount !== verusKilledCount) {
        addError(
          `${tag}: validated Verus kill evidence (${verusKillEvidenceValidCount}) != verusKilledCount (${verusKilledCount})`,
        )
      }
      if (slice.shardIndex === 0 && countsValid) {
        const expectedEquivCount = equivalentMutants.filter(item => item.file === expectedTarget.file).length
        if (equivalentVerifiedCount !== expectedEquivCount) {
          addError(
            `${tag}: equivalentVerifiedCount (${equivalentVerifiedCount}) != declared (${expectedEquivCount}); update EQUIVALENT_MUTANTS in scripts/ci/mutants.ts`,
          )
        }
        if (equivalentEvidenceValidCount !== equivalentVerifiedCount) {
          addError(
            `${tag}: validated Verus equivalence evidence (${equivalentEvidenceValidCount}) != equivalentVerifiedCount (${equivalentVerifiedCount})`,
          )
        }
      }
    }
    if (typeof baseline.testExitCode !== "number" || baseline.testExitCode !== 0) {
      addError(`${tag}: clean baseline testExitCode != 0`)
    }
    if (typeof baseline.testSeconds !== "number" || !Number.isFinite(baseline.testSeconds) || baseline.testSeconds < 0) {
      addError(`${tag}: missing finite clean baseline test duration`)
    } else {
      const expectedTimeout = deriveTestTimeoutSeconds(
        baseline.testSeconds,
        expectedTarget.timeoutMultiplier,
        expectedTarget.minimumTestTimeoutSeconds,
      )
      if (typeof slice.derivedTestTimeoutSeconds !== "number" || slice.derivedTestTimeoutSeconds !== expectedTimeout) {
        addError(`${tag}: derivedTestTimeoutSeconds mismatch`)
      }
    }
  }
  if (slice.deadlineExceeded === true) {
    addError(`${tag}: soft shard deadline exceeded`)
  }
  if (countsValid) {
    if (untestedCount > 0) {
      addError(`${tag}: ${untestedCount} assigned mutant(s) were not tested`)
    }
    if (infraErrorCount > 0) {
      addError(`${tag}: ${infraErrorCount} mutant(s) failed with non-compile/non-test or non-postcondition status`)
    }
    if (timeoutCount > 0) {
      addError(`${tag}: ${timeoutCount} timed-out mutant(s)`)
    }
    if (missedCount > 0) {
      addError(`${tag}: ${missedCount} survived mutant(s)`, false)
      if (!Array.isArray(slice.publicErrorCodes) || !slice.publicErrorCodes.includes("survived_mutants")) {
        addError(`${tag}: missing survived_mutants error code`, true)
      }
    }
    if (expectedTarget.mode === "nextest" && assignedCount > 0 && caughtCount === 0) {
      addError(`${tag}: 0 mutants caught (cannot verify tests executed on viable mutants)`, missedCount === 0)
    }
    if (expectedTarget.mode === "verus" && assignedCount > 0 && verusKilledCount === 0) {
      addError(`${tag}: 0 mutants killed by Verus`, missedCount === 0)
    }
    if (expectedTarget.requiredCaught.length > 0) {
      if (slice.requiredCaughtOk !== true) {
        addError(`${tag}: required caught check failed (details in encrypted private report)`, missedCount === 0)
      } else if (caughtCount < expectedTarget.requiredCaught.length) {
        addError(
          `${tag}: requiredCaughtOk=true inconsistent with caughtCount (${caughtCount}) < ${expectedTarget.requiredCaught.length}`,
        )
      }
    }
  }
  if (slice.workingTreeCleanAfter !== true) {
    addError(`${tag}: working tree dirty after run`)
  }
  if (typeof slice.exitCode === "number" && Number.isInteger(slice.exitCode)) {
    const expectedSurvivorExit = expectedTarget.mode === "nextest" ? 2 : 1
    if (countsValid && missedCount > 0) {
      if (slice.exitCode !== expectedSurvivorExit) {
        addError(`${tag}: slice runner exited ${slice.exitCode} with survived mutants (expected ${expectedSurvivorExit})`, true)
      }
    } else if (slice.exitCode !== 0) {
      if (errors.length === 0) {
        addError(`${tag}: slice runner exited ${slice.exitCode}`)
      } else {
        testingIncomplete = true
      }
    }
  }
  return { errors, testingIncomplete }
}

export function validatePublicSliceAgainstRegistry(
  slice: PublicSliceManifest,
  expectedTarget: MutantTargetSpec,
  equivalentMutants: readonly EquivalentMutantSpec[] = EQUIVALENT_MUTANTS,
  expectedCounts?: { readonly discoveredCount: number; readonly assignedCount: number } | null,
): readonly string[] {
  return validatePublicSliceTestingState(slice, expectedTarget, equivalentMutants, expectedCounts).errors
}

function readJsonIfPresent<T>(path: string): Effect.Effect<T | null, AppError> {
  return Effect.gen(function* () {
    if (!isRegularFile(path)) return null
    const raw = yield* readFileText(path)
    return safeParseJson<T>(raw)
  })
}

interface SpawnOutcome {
  readonly exitCode: number
  readonly durationSeconds: number
  readonly timedOut: boolean
}

interface CapturedSpawnOutcome extends SpawnOutcome {
  readonly stdout: string
  readonly stderr: string
}

export function runCaptureExact(
  command: readonly [string, ...string[]],
  cwd: string,
  env: Record<string, string>,
): Effect.Effect<CapturedSpawnOutcome, AppError> {
  return Effect.tryPromise({
    try: async () => {
      const start = performance.now()
      const proc = Bun.spawn([...command], {
        cwd,
        env,
        stdin: "ignore",
        stdout: "pipe",
        stderr: "pipe",
      })
      const [stdout, stderr, exitCode] = await Promise.all([
        new Response(proc.stdout).text(),
        new Response(proc.stderr).text(),
        proc.exited,
      ])
      const durationSeconds = (performance.now() - start) / 1000
      return { exitCode, durationSeconds, timedOut: false, stdout, stderr }
    },
    catch: () => new ScriptError({ message: "subprocess execution failed", exitCode: 1 }),
  })
}

function runCommandToFileWithDeadline(
  command: readonly [string, ...string[]],
  cwd: string,
  env: Record<string, string>,
  logFilePath: string,
  deadlineMs: number,
  append: boolean = false,
): Effect.Effect<SpawnOutcome, AppError> {
  return Effect.tryPromise({
    try: async () => {
      const remaining = deadlineMs - Date.now()
      if (remaining <= 0) {
        return { exitCode: 124, durationSeconds: 0, timedOut: true }
      }
      const fd = openSync(logFilePath, append ? "a" : "w", 0o600)
      try {
        const start = performance.now()
        const proc = Bun.spawn([...command], {
          cwd,
          env,
          stdin: "ignore",
          stdout: fd,
          stderr: fd,
        })
        let timedOut = false
        const timer = setTimeout(() => {
          timedOut = true
          proc.kill("SIGTERM")
          setTimeout(() => {
            try {
              proc.kill("SIGKILL")
            } catch {
              return
            }
          }, 10_000).unref()
        }, remaining)
        const exitCode = await proc.exited
        clearTimeout(timer)
        const durationSeconds = (performance.now() - start) / 1000
        return { exitCode, durationSeconds, timedOut }
      } finally {
        closeSync(fd)
      }
    },
    catch: () => new ScriptError({ message: "subprocess execution failed", exitCode: 1 }),
  })
}

function runCaptureWithDeadline(
  command: readonly [string, ...string[]],
  cwd: string,
  env: Record<string, string>,
  deadlineMs: number,
): Effect.Effect<CapturedSpawnOutcome, AppError> {
  return Effect.tryPromise({
    try: async () => {
      const remaining = deadlineMs - Date.now()
      if (remaining <= 0) {
        return { exitCode: 124, durationSeconds: 0, timedOut: true, stdout: "", stderr: "" }
      }
      const start = performance.now()
      const proc = Bun.spawn([...command], {
        cwd,
        env,
        stdin: "ignore",
        stdout: "pipe",
        stderr: "pipe",
      })
      let timedOut = false
      const timer = setTimeout(() => {
        timedOut = true
        proc.kill("SIGTERM")
        setTimeout(() => {
          try {
            proc.kill("SIGKILL")
          } catch {
            return
          }
        }, 5_000).unref()
      }, remaining)
      const [stdout, stderr, exitCode] = await Promise.all([
        new Response(proc.stdout).text(),
        new Response(proc.stderr).text(),
        proc.exited,
      ])
      clearTimeout(timer)
      const durationSeconds = (performance.now() - start) / 1000
      return { exitCode, durationSeconds, timedOut, stdout, stderr }
    },
    catch: () => new ScriptError({ message: "subprocess execution failed", exitCode: 1 }),
  })
}

function makePlannedSlice(
  target: MutantTargetSpec,
  sliceRef: ShardSliceRef,
  discoveredIds: readonly string[],
  assignedIds: readonly string[],
): SliceManifest {
  return {
    targetId: target.id,
    mode: target.mode,
    package: target.package,
    file: target.file,
    examineRegex: target.examineRegex,
    excludeRegexes: target.excludeRegexes,
    shardIndex: sliceRef.shardIndex,
    shardCount: sliceRef.shardCount,
    sharding: sliceRef.shardCount > 1 ? SHARDING_STRATEGY : "single",
    testPackages: target.testPackages,
    cargoFeatures: target.cargoFeatures,
    cargoTargets: target.cargoTargets,
    nextestProfile: target.mode === "nextest" ? NEXTEST_MUTANTS_PROFILE : null,
    nextestConfig: target.mode === "nextest" ? NEXTEST_MUTANTS_CONFIG_REL : null,
    nextestFilter: target.nextestFilter,
    reachingReason: target.reachingReason,
    excludedTests: target.excludedTests,
    timeoutMultiplier: target.timeoutMultiplier,
    minimumTestTimeoutSeconds: target.minimumTestTimeoutSeconds,
    buildTimeoutSeconds: target.buildTimeoutSeconds,
    discoveredIds,
    assignedIds,
    caughtIds: [],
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
    untestedIds: [...assignedIds],
    baseline: {
      summary: "Skipped",
      buildSeconds: null,
      testSeconds: null,
      buildExitCode: null,
      testExitCode: null,
      verusVerifiedCount: null,
    },
    derivedTestTimeoutSeconds: null,
    requiredCaught: evaluateRequiredCaught(target.requiredCaught, []),
    workingTreeCleanAfter: true,
    deadlineExceeded: false,
    exitCode: -1,
    cargoMutantsVersion: null,
    verusVersion: null,
    errors: [],
  }
}

function writeEncryptedShardOutputs(
  outDir: string,
  shard: MutantShardSpec,
  commitSha: string,
  completed: boolean,
  deadlineExceeded: boolean,
  publicSlices: readonly PublicSliceManifest[],
  privateSlices: readonly PrivateSliceDetails[],
  publicKeyPem: string,
): Effect.Effect<PublicShardManifest, AppError> {
  return Effect.gen(function* () {
    const generatedAt = new Date().toISOString()
    const privateReport: PrivateShardReport = {
      schemaVersion: PUBLIC_MANIFEST_SCHEMA_VERSION,
      shardId: shard.id,
      runner: shard.runner,
      commitSha,
      generatedAt,
      completed,
      deadlineExceeded,
      slices: privateSlices,
    }
    const aad = `${ENCRYPTED_REPORT_FORMAT}:${shard.id}:${commitSha}`
    const encrypted = yield* Effect.tryPromise({
      try: () => encryptPrivateReport(privateReport, publicKeyPem, aad),
      catch: () => new ScriptError({ message: "failed to encrypt private shard report", exitCode: 1 }),
    })
    const encPath = join(outDir, PRIVATE_REPORT_FILENAME)
    yield* writeFileText(encPath, encrypted.json)
    const manifest: PublicShardManifest = {
      schemaVersion: PUBLIC_MANIFEST_SCHEMA_VERSION,
      shardId: shard.id,
      runner: shard.runner,
      commitSha,
      generatedAt,
      completed,
      deadlineExceeded,
      privateReport: {
        filename: PRIVATE_REPORT_FILENAME,
        format: encrypted.envelope.format,
        alg: encrypted.envelope.alg,
        keyFingerprint: encrypted.envelope.keyFingerprint,
        sha256: encrypted.sha256,
        bytes: encrypted.bytes,
      },
      slices: publicSlices,
    }
    yield* writeFileText(join(outDir, "manifest.json"), `${JSON.stringify(manifest, null, 2)}\n`)
    return manifest
  })
}

interface DiscoveredSlicePlan {
  readonly rawEntries: readonly MutantJsonEntry[]
  readonly discoveredIds: readonly string[]
  readonly assignedIds: readonly string[]
  readonly publicErrorCodes: readonly PublicSliceErrorCode[]
  readonly privateErrors: readonly string[]
}

function discoverSlicePlan(
  cwd: string,
  env: Record<string, string>,
  sliceRef: ShardSliceRef,
): Effect.Effect<DiscoveredSlicePlan, AppError> {
  return Effect.gen(function* () {
    const target = targetById(sliceRef.targetId)
    const cargoMutantsEnv = sanitizeCargoMutantsEnv(env)
    const publicErrorCodes: PublicSliceErrorCode[] = []
    const privateErrors: string[] = []
    if (target.mode === "verus") {
      const listRaw = yield* runCaptureExact(buildRawFileListArgs(target.package, target.file), cwd, cargoMutantsEnv)
      let rawEntries: readonly MutantJsonEntry[] = []
      let discoveredIds: readonly string[] = []
      if (listRaw.exitCode !== 0) {
        publicErrorCodes.push("discovery_failed")
        privateErrors.push(`${target.id}: cargo mutants --list --json exited ${listRaw.exitCode}: ${listRaw.stderr.trim()}`)
      } else {
        const parsedRaw = safeParseJson<unknown>(listRaw.stdout)
        if (parsedRaw === null) {
          publicErrorCodes.push("discovery_failed")
          privateErrors.push(`${target.id}: cargo mutants --list --json produced invalid JSON`)
        } else {
          rawEntries = extractMutantEntries(parsedRaw)
          discoveredIds = filterTargetMutants(
            rawEntries.map(entry => entry.name!),
            target,
          )
        }
      }
      const assignedIds = selectShardIds(discoveredIds, sliceRef.shardIndex, sliceRef.shardCount)
      return { rawEntries, discoveredIds, assignedIds, publicErrorCodes, privateErrors }
    }

    const listAll = yield* runCaptureExact(buildListMutantsArgs(target), cwd, cargoMutantsEnv)
    let discoveredIds: readonly string[] = []
    if (listAll.exitCode !== 0) {
      publicErrorCodes.push("discovery_failed")
      privateErrors.push(`${target.id}: cargo mutants --list --json exited ${listAll.exitCode}: ${listAll.stderr.trim()}`)
    } else {
      const parsedAll = safeParseJson<unknown>(listAll.stdout)
      if (parsedAll === null) {
        publicErrorCodes.push("discovery_failed")
        privateErrors.push(`${target.id}: cargo mutants --list --json produced invalid JSON`)
      } else {
        discoveredIds = extractMutantNames(parsedAll)
      }
    }

    let assignedIds: readonly string[] = selectShardIds(discoveredIds, sliceRef.shardIndex, sliceRef.shardCount)
    if (sliceRef.shardCount > 1 && discoveredIds.length > 0) {
      const listShard = yield* runCaptureExact(buildListMutantsArgs(target, sliceRef), cwd, cargoMutantsEnv)
      if (listShard.exitCode !== 0) {
        publicErrorCodes.push("discovery_failed")
        privateErrors.push(`${target.id}: sharded --list --json exited ${listShard.exitCode}: ${listShard.stderr.trim()}`)
      } else {
        const parsedShard = safeParseJson<unknown>(listShard.stdout)
        if (parsedShard === null) {
          publicErrorCodes.push("discovery_failed")
          privateErrors.push(`${target.id}: sharded --list --json produced invalid JSON`)
        } else {
          assignedIds = extractMutantNames(parsedShard)
        }
      }
    }
    return { rawEntries: [], discoveredIds, assignedIds, publicErrorCodes, privateErrors }
  })
}

interface ExecutedSliceResult {
  readonly publicSlice: PublicSliceManifest
  readonly privateDetails: PrivateSliceDetails
}

function runVerusSlice(
  cwd: string,
  env: Record<string, string>,
  sliceRef: ShardSliceRef,
  discoveredPlan: DiscoveredSlicePlan,
  deadlineMs: number,
): Effect.Effect<ExecutedSliceResult, AppError> {
  return Effect.acquireUseRelease(
    Effect.sync(() => mkdtempSync(join(tmpdir(), "norn-verus-mutants-"))),
    verusWorkDir =>
      Effect.gen(function* () {
        const target = targetById(sliceRef.targetId)

        const discoveredIds = discoveredPlan.discoveredIds
        const assignedIds = discoveredPlan.assignedIds
        const extraPublicErrorCodes: PublicSliceErrorCode[] = [...discoveredPlan.publicErrorCodes]
        const extraPrivateErrors = [...discoveredPlan.privateErrors]
        const verusEnv = sanitizeCargoMutantsEnv(env)
        const verusBin = resolveVerusBinary(verusEnv)
        if (!verusEnv.VERUS_Z3_PATH && verusEnv.VERUS_ROOT) {
          verusEnv.VERUS_Z3_PATH = join(verusEnv.VERUS_ROOT, "z3")
        }

        const versionRun = yield* runCaptureExact([verusBin, "--version"], verusWorkDir, verusEnv)
        const verusVersion =
          versionRun.exitCode === 0 ? parseVerusVersion(`${versionRun.stdout}\n${versionRun.stderr}`) : null
        if (verusVersion !== VERUS_VERSION) {
          extraPublicErrorCodes.push("verus_version_mismatch")
          extraPrivateErrors.push(
            `${target.id}: expected pinned Verus ${VERUS_VERSION}, got '${verusVersion ?? "unknown"}' (${versionRun.stdout.trim()} ${versionRun.stderr.trim()})`,
          )
        }

        const sourcePath = join(cwd, target.file)
        const sourceText = yield* readFileText(sourcePath)
        const fileName = basename(target.file)
        const workFilePath = join(verusWorkDir, fileName)
        yield* writeFileText(workFilePath, sourceText)

        yield* writeLine(`::notice::mutants ${target.id} clean baseline Verus check`)
        const baselineRun = yield* runCaptureWithDeadline(
          buildVerusArgs(verusBin, fileName),
          verusWorkDir,
          verusEnv,
          deadlineMs,
        )
        const baselineOutput = `${baselineRun.stdout}\n${baselineRun.stderr}`
        const baselineSummaries = parseVerusSummaries(baselineOutput)
        const baselineVerified =
          baselineRun.exitCode === 0 && baselineSummaries.length === 1 && baselineSummaries[0]!.errors === 0
            ? baselineSummaries[0]!.verified
            : null

        if (baselineRun.timedOut || baselineVerified === null || baselineVerified <= 0) {
          const failedSlice: SliceManifest = {
            ...makePlannedSlice(target, sliceRef, discoveredIds, assignedIds),
            baseline: {
              summary: baselineRun.timedOut ? "DeadlineExceeded" : "TestFailed",
              buildSeconds: null,
              testSeconds: baselineRun.durationSeconds,
              buildExitCode: null,
              testExitCode: baselineRun.exitCode,
              verusVerifiedCount: baselineVerified,
            },
            deadlineExceeded: baselineRun.timedOut,
            exitCode: baselineRun.exitCode,
            verusVersion,
          }
          const projected = toPublicSliceManifest(failedSlice, target, extraPublicErrorCodes)
          return {
            publicSlice: projected.publicSlice,
            privateDetails: {
              slice: { ...failedSlice, errors: [...extraPrivateErrors, ...projected.privateErrors] },
              privateErrors: [...extraPrivateErrors, ...projected.privateErrors],
              cargoMutantsLogExcerpt: baselineOutput.slice(-65_536),
            },
          }
        }

        const derivedTimeout = deriveTestTimeoutSeconds(
          baselineRun.durationSeconds,
          target.timeoutMultiplier,
          target.minimumTestTimeoutSeconds,
        )!
        yield* writeLine(
          `::notice::mutants ${target.id} discovered=${discoveredIds.length} assigned=${assignedIds.length} baseline=${baselineRun.durationSeconds.toFixed(3)}s verified=${baselineVerified} derived_timeout=${derivedTimeout}s`,
        )

        const rawEntryByName = new Map(discoveredPlan.rawEntries.map(entry => [entry.name!, entry]))
        const verusKilledIds: string[] = []
        const verusKillEvidence: VerusKillEvidence[] = []
        const missedIds: string[] = []
        const timeoutIds: string[] = []
        const infraErrorIds: string[] = []
        const untestedIds: string[] = []
        const equivalentVerifiedIds: string[] = []
        const equivalentEvidence: VerusEquivEvidence[] = []
        let deadlineExceeded = false
        let missingSpanCount = 0
        let spanApplyErrorCount = 0

        for (const id of assignedIds) {
          if (Date.now() >= deadlineMs) {
            deadlineExceeded = true
            untestedIds.push(id)
            continue
          }
          const entry = rawEntryByName.get(id)
          if (!entry || !entry.span || typeof entry.replacement !== "string" || !entry.function) {
            infraErrorIds.push(id)
            missingSpanCount += 1
            extraPrivateErrors.push(`${target.id}: missing structured span/function metadata for mutant '${id}'`)
            continue
          }
          let mutatedSource: string
          let lineDelta: number
          try {
            const applied = applySpanReplacement(sourceText, entry.span, entry.replacement)
            mutatedSource = applied.mutatedSource
            lineDelta = applied.lineDelta
          } catch (err) {
            infraErrorIds.push(id)
            spanApplyErrorCount += 1
            extraPrivateErrors.push(`${target.id}: failed applying span for '${id}': ${String(err)}`)
            continue
          }

          yield* writeFileText(workFilePath, mutatedSource)
          const mutantDeadlineMs = Math.min(deadlineMs, Date.now() + derivedTimeout * 1000)
          const run = yield* runCaptureWithDeadline(
            buildVerusArgs(verusBin, fileName),
            verusWorkDir,
            verusEnv,
            mutantDeadlineMs,
          )
          const output = `${run.stdout}\n${run.stderr}`
          if (run.timedOut) {
            timeoutIds.push(id)
            if (Date.now() >= deadlineMs) {
              deadlineExceeded = true
            }
            continue
          }
          const allowedStart = entry.function.span.start.line
          const allowedEnd = entry.function.span.end.line + lineDelta
          const summaries = parseVerusSummaries(output)
          if (
            summaries.length === 1 &&
            checkVerusPostconditionRejection(run.exitCode, output, fileName, allowedStart, allowedEnd)
          ) {
            verusKilledIds.push(id)
            verusKillEvidence.push({
              id,
              exitCode: run.exitCode,
              verified: summaries[0]!.verified,
              errors: summaries[0]!.errors,
              allowedStartLine: allowedStart,
              allowedEndLine: allowedEnd,
              outputExcerpt: extractVerusRejectionExcerpt(output),
            })
          } else {
            if (run.exitCode === 0 && summaries.length === 1 && summaries[0]!.errors === 0) {
              missedIds.push(id)
              extraPrivateErrors.push(`Verus accepted mutant without rejecting contract: ${id}`)
            } else {
              infraErrorIds.push(id)
              extraPrivateErrors.push(
                `Verus non-postcondition failure on ${id} (exit ${run.exitCode}): ${output.trim().slice(0, 500)}`,
              )
            }
          }
        }

        if (missingSpanCount > 0 || spanApplyErrorCount > 0) {
          extraPublicErrorCodes.push("span_metadata_invalid")
        }

        let missingEquivCount = 0
        let failedEquivGenCount = 0
        let failedEquivProofCount = 0
        let equivDeadlineSkippedCount = 0
        if (sliceRef.shardIndex === 0) {
          const fileEquivalents = EQUIVALENT_MUTANTS.filter(item => item.file === target.file)
          for (const [idx, equiv] of fileEquivalents.entries()) {
            if (Date.now() >= deadlineMs) {
              deadlineExceeded = true
              equivDeadlineSkippedCount += 1
              extraPrivateErrors.push(`${target.id}: deadline exceeded before Verus equivalence check for '${equiv.name}'`)
              continue
            }
            const entry = rawEntryByName.get(equiv.name)
            if (!entry) {
              missingEquivCount += 1
              extraPrivateErrors.push(
                `${target.id}: declared equivalent mutant absent from inventory: '${equiv.name}'; update EQUIVALENT_MUTANTS in scripts/ci/mutants.ts`,
              )
              continue
            }
            let equivSource: string
            try {
              equivSource = buildVerusEquivalenceSource(sourceText, entry, idx)
            } catch (err) {
              failedEquivGenCount += 1
              extraPrivateErrors.push(
                `${target.id}: failed generating Verus equivalence check for '${equiv.name}': ${String(err)}`,
              )
              continue
            }
            yield* writeFileText(workFilePath, equivSource)
            const equivDeadlineMs = Math.min(deadlineMs, Date.now() + derivedTimeout * 1000)
            const run = yield* runCaptureWithDeadline(
              buildVerusArgs(verusBin, fileName),
              verusWorkDir,
              verusEnv,
              equivDeadlineMs,
            )
            const output = `${run.stdout}\n${run.stderr}`
            const summaries = parseVerusSummaries(output)
            if (
              !run.timedOut &&
              run.exitCode === 0 &&
              summaries.length === 1 &&
              summaries[0]!.errors === 0 &&
              summaries[0]!.verified === baselineVerified + 1
            ) {
              equivalentVerifiedIds.push(equiv.name)
              equivalentEvidence.push({
                name: equiv.name,
                exitCode: run.exitCode,
                verified: summaries[0]!.verified,
                errors: summaries[0]!.errors,
              })
            } else {
              if (run.timedOut && Date.now() >= deadlineMs) deadlineExceeded = true
              failedEquivProofCount += 1
              extraPrivateErrors.push(
                `${target.id}: Verus equivalence proof failed for '${equiv.name}' (exit ${run.exitCode}): ${output.trim().slice(0, 400)}`,
              )
            }
          }
          if (equivDeadlineSkippedCount > 0) extraPublicErrorCodes.push("deadline_exceeded")
          if (missingEquivCount > 0) extraPublicErrorCodes.push("equivalent_count_mismatch")
          if (failedEquivGenCount > 0 || failedEquivProofCount > 0) {
            extraPublicErrorCodes.push("equivalent_proof_failed")
          }
        }

        yield* writeLine(
          `::notice::mutants ${target.id} complete: killed=${verusKilledIds.length} equivalent=${equivalentVerifiedIds.length} survived=${missedIds.length} timeout=${timeoutIds.length} infra=${infraErrorIds.length} untested=${untestedIds.length}`,
        )

        const statusResult = yield* runCaptureExact(["git", "status", "--porcelain"], cwd, verusEnv)
        const workingTreeCleanAfter = statusResult.exitCode === 0 && statusResult.stdout.trim() === ""

        const finalSlice: SliceManifest = {
          targetId: target.id,
          mode: "verus",
          package: target.package,
          file: target.file,
          examineRegex: target.examineRegex,
          excludeRegexes: target.excludeRegexes,
          shardIndex: sliceRef.shardIndex,
          shardCount: sliceRef.shardCount,
          sharding: sliceRef.shardCount > 1 ? SHARDING_STRATEGY : "single",
          testPackages: target.testPackages,
          cargoFeatures: target.cargoFeatures,
          cargoTargets: target.cargoTargets,
          nextestProfile: null,
          nextestConfig: null,
          nextestFilter: target.nextestFilter,
          reachingReason: target.reachingReason,
          excludedTests: target.excludedTests,
          timeoutMultiplier: target.timeoutMultiplier,
          minimumTestTimeoutSeconds: target.minimumTestTimeoutSeconds,
          buildTimeoutSeconds: target.buildTimeoutSeconds,
          discoveredIds,
          assignedIds,
          caughtIds: [],
          verusKilledIds,
          verusKillEvidence,
          equivalentVerifiedIds,
          equivalentEvidence,
          missedIds,
          timeoutIds,
          unviableIds: [],
          unviableEvidence: [],
          infraErrorIds,
          duplicateOutcomeIds: [],
          unknownOutcomeIds: [],
          untestedIds,
          baseline: {
            summary: "Success",
            buildSeconds: null,
            testSeconds: baselineRun.durationSeconds,
            buildExitCode: null,
            testExitCode: baselineRun.exitCode,
            verusVerifiedCount: baselineVerified,
          },
          derivedTestTimeoutSeconds: derivedTimeout,
          requiredCaught: evaluateRequiredCaught(target.requiredCaught, []),
          workingTreeCleanAfter,
          deadlineExceeded,
          exitCode:
            extraPublicErrorCodes.length === 0 &&
            missedIds.length === 0 &&
            timeoutIds.length === 0 &&
            infraErrorIds.length === 0 &&
            untestedIds.length === 0 &&
            !deadlineExceeded
              ? 0
              : 1,
          cargoMutantsVersion: null,
          verusVersion,
          errors: [],
        }
        const canonicalBounds = computeCanonicalVerusBounds(sourceText, discoveredPlan.rawEntries)
        const projected = toPublicSliceManifest(
          finalSlice,
          target,
          extraPublicErrorCodes,
          EQUIVALENT_MUTANTS,
          canonicalBounds,
        )
        return {
          publicSlice: projected.publicSlice,
          privateDetails: {
            slice: { ...finalSlice, errors: [...extraPrivateErrors, ...projected.privateErrors] },
            privateErrors: [...extraPrivateErrors, ...projected.privateErrors],
            cargoMutantsLogExcerpt: null,
          },
        }
      }),
    verusWorkDir =>
      Effect.sync(() => {
        try {
          rmSync(verusWorkDir, { recursive: true, force: true })
        } catch {
          return
        }
      }),
  )
}

function runSlice(
  cwd: string,
  env: Record<string, string>,
  sliceRef: ShardSliceRef,
  discoveredPlan: DiscoveredSlicePlan,
  deadlineMs: number,
  configPath: string,
): Effect.Effect<ExecutedSliceResult, AppError> {
  const target = targetById(sliceRef.targetId)
  if (target.mode === "verus") {
    return runVerusSlice(cwd, env, sliceRef, discoveredPlan, deadlineMs)
  }

  return Effect.acquireUseRelease(
    Effect.sync(() => mkdtempSync(join(tmpdir(), "norn-mutants-private-"))),
    privateWorkDir =>
      Effect.gen(function* () {
        const discoveredIds = discoveredPlan.discoveredIds
        let assignedIds = discoveredPlan.assignedIds
        const extraPublicErrorCodes: PublicSliceErrorCode[] = [...discoveredPlan.publicErrorCodes]
        const extraPrivateErrors = [...discoveredPlan.privateErrors]
        const cargoMutantsEnv = sanitizeCargoMutantsEnv(env)
        const baselineLogPath = join(privateWorkDir, "baseline.log")

        if (Date.now() >= deadlineMs) {
          const skipped = makePlannedSlice(target, sliceRef, discoveredIds, assignedIds)
          const timedSlice: SliceManifest = {
            ...skipped,
            baseline: { ...skipped.baseline, summary: "DeadlineExceeded" },
            deadlineExceeded: true,
            exitCode: 124,
          }
          const projected = toPublicSliceManifest(timedSlice, target, extraPublicErrorCodes)
          return {
            publicSlice: projected.publicSlice,
            privateDetails: {
              slice: { ...timedSlice, errors: [...extraPrivateErrors, ...projected.privateErrors] },
              privateErrors: [...extraPrivateErrors, ...projected.privateErrors],
              cargoMutantsLogExcerpt: null,
            },
          }
        }

        yield* writeLine(
          `::notice::mutants ${target.id} (${sliceRef.shardIndex}/${sliceRef.shardCount}) clean baseline build`,
        )
        const buildRun = yield* runCommandToFileWithDeadline(
          buildBaselineBuildArgs(target, configPath),
          cwd,
          cargoMutantsEnv,
          baselineLogPath,
          deadlineMs,
          false,
        )
        if (buildRun.timedOut || buildRun.exitCode !== 0) {
          let baselineExcerpt: string | null = null
          if (isRegularFile(baselineLogPath)) {
            const raw = yield* readFileText(baselineLogPath)
            baselineExcerpt = raw.slice(-65_536)
          }
          const failedSlice: SliceManifest = {
            ...makePlannedSlice(target, sliceRef, discoveredIds, assignedIds),
            baseline: {
              summary: buildRun.timedOut ? "DeadlineExceeded" : "BuildFailed",
              buildSeconds: buildRun.durationSeconds,
              testSeconds: null,
              buildExitCode: buildRun.exitCode,
              testExitCode: null,
              verusVerifiedCount: null,
            },
            deadlineExceeded: buildRun.timedOut,
            exitCode: buildRun.exitCode,
          }
          const projected = toPublicSliceManifest(failedSlice, target, extraPublicErrorCodes)
          return {
            publicSlice: projected.publicSlice,
            privateDetails: {
              slice: { ...failedSlice, errors: [...extraPrivateErrors, ...projected.privateErrors] },
              privateErrors: [...extraPrivateErrors, ...projected.privateErrors],
              cargoMutantsLogExcerpt: baselineExcerpt,
            },
          }
        }

        yield* writeLine(
          `::notice::mutants ${target.id} (${sliceRef.shardIndex}/${sliceRef.shardCount}) clean baseline test`,
        )
        const testRun = yield* runCommandToFileWithDeadline(
          buildBaselineTestArgs(target, configPath),
          cwd,
          cargoMutantsEnv,
          baselineLogPath,
          deadlineMs,
          true,
        )
        if (testRun.timedOut || testRun.exitCode !== 0) {
          let baselineExcerpt: string | null = null
          if (isRegularFile(baselineLogPath)) {
            const raw = yield* readFileText(baselineLogPath)
            baselineExcerpt = raw.slice(-65_536)
          }
          const failedSlice: SliceManifest = {
            ...makePlannedSlice(target, sliceRef, discoveredIds, assignedIds),
            baseline: {
              summary: testRun.timedOut ? "DeadlineExceeded" : "TestFailed",
              buildSeconds: buildRun.durationSeconds,
              testSeconds: testRun.durationSeconds,
              buildExitCode: buildRun.exitCode,
              testExitCode: testRun.exitCode,
              verusVerifiedCount: null,
            },
            deadlineExceeded: testRun.timedOut,
            exitCode: testRun.exitCode,
          }
          const projected = toPublicSliceManifest(failedSlice, target, extraPublicErrorCodes)
          return {
            publicSlice: projected.publicSlice,
            privateDetails: {
              slice: { ...failedSlice, errors: [...extraPrivateErrors, ...projected.privateErrors] },
              privateErrors: [...extraPrivateErrors, ...projected.privateErrors],
              cargoMutantsLogExcerpt: baselineExcerpt,
            },
          }
        }

        const derivedTimeout = deriveTestTimeoutSeconds(
          testRun.durationSeconds,
          target.timeoutMultiplier,
          target.minimumTestTimeoutSeconds,
        )!
        yield* writeLine(
          `::notice::mutants ${target.id} (${sliceRef.shardIndex}/${sliceRef.shardCount}) discovered=${discoveredIds.length} assigned=${assignedIds.length} baseline=${testRun.durationSeconds.toFixed(3)}s derived_timeout=${derivedTimeout}s`,
        )

        const preMutateStatus = yield* runCaptureExact(["git", "status", "--porcelain"], cwd, cargoMutantsEnv)
        if (preMutateStatus.exitCode !== 0 || preMutateStatus.stdout.trim() !== "") {
          const dirtySlice: SliceManifest = {
            ...makePlannedSlice(target, sliceRef, discoveredIds, assignedIds),
            baseline: {
              summary: "Success",
              buildSeconds: buildRun.durationSeconds,
              testSeconds: testRun.durationSeconds,
              buildExitCode: buildRun.exitCode,
              testExitCode: testRun.exitCode,
              verusVerifiedCount: null,
            },
            derivedTestTimeoutSeconds: derivedTimeout,
            workingTreeCleanAfter: false,
            exitCode: 1,
          }
          const projected = toPublicSliceManifest(dirtySlice, target, [...extraPublicErrorCodes, "working_tree_dirty"])
          return {
            publicSlice: projected.publicSlice,
            privateDetails: {
              slice: { ...dirtySlice, errors: [...extraPrivateErrors, ...projected.privateErrors] },
              privateErrors: [
                ...extraPrivateErrors,
                ...projected.privateErrors,
                "working tree was already dirty before in-place mutation; refusing to discard edits",
              ],
              cargoMutantsLogExcerpt: null,
            },
          }
        }

        const privateOutDir = join(privateWorkDir, "out")
        const privateLogPath = join(privateWorkDir, "cargo-mutants.log")
        yield* ensureDir(privateOutDir)

        let dirtyBeforeRestore = false
        const mutantsRun = yield* runCommandToFileWithDeadline(
          buildRunMutantsArgs(target, sliceRef, privateOutDir, derivedTimeout, configPath),
          cwd,
          cargoMutantsEnv,
          privateLogPath,
          deadlineMs,
          false,
        ).pipe(
          Effect.ensuring(
            Effect.exit(
              Effect.gen(function* () {
                const statusExit = yield* Effect.exit(
                  runCaptureExact(["git", "status", "--porcelain"], cwd, cargoMutantsEnv),
                )
                const isDirty =
                  statusExit._tag !== "Success" ||
                  statusExit.value.exitCode !== 0 ||
                  statusExit.value.stdout.trim() !== ""
                if (isDirty) {
                  dirtyBeforeRestore = true
                  yield* Effect.exit(runCaptureExact(["git", "checkout", "--", target.file], cwd, cargoMutantsEnv))
                }
              }),
            ),
          ),
        )

        const statusResult = yield* runCaptureExact(["git", "status", "--porcelain"], cwd, cargoMutantsEnv)
        const workingTreeCleanAfter =
          !dirtyBeforeRestore && statusResult.exitCode === 0 && statusResult.stdout.trim() === ""

        const mutantsOutDir = join(privateOutDir, "mutants.out")
        const mutantsList = yield* readJsonIfPresent<readonly MutantJsonEntry[]>(join(mutantsOutDir, "mutants.json"))
        const rawOutcomes = yield* readJsonIfPresent<unknown>(join(mutantsOutDir, "outcomes.json"))
        const outcomes = parseOutcomesJson(rawOutcomes)
        if (outcomes === null && (!mutantsRun.timedOut || rawOutcomes !== null)) {
          extraPublicErrorCodes.push("runner_error")
          extraPrivateErrors.push(
            `${target.id}: cargo mutants exited ${mutantsRun.exitCode} without valid outcomes.json`,
          )
        }
        if (mutantsList) {
          assignedIds = extractMutantNames(mutantsList)
        }

        const logTextByPath = new Map<string, string>()
        for (const entry of outcomes?.outcomes ?? []) {
          if (entry.summary === "Unviable" && typeof entry.log_path === "string" && entry.log_path.trim() !== "") {
            const fullLogPath = join(mutantsOutDir, entry.log_path)
            if (isRegularFile(fullLogPath)) {
              logTextByPath.set(entry.log_path, yield* readFileText(fullLogPath))
            }
          }
        }

        const classified = classifyOutcomes(
          assignedIds,
          outcomes,
          [target.file, ...target.unviableDiagnosticFiles],
          path => logTextByPath.get(path) ?? null,
        )
        const requiredCaught = evaluateRequiredCaught(target.requiredCaught, classified.caughtIds)

        let cargoMutantsLogExcerpt: string | null = null
        if (isRegularFile(privateLogPath)) {
          const fullLog = yield* readFileText(privateLogPath)
          cargoMutantsLogExcerpt = fullLog.slice(-65_536)
        }

        yield* writeLine(
          `::notice::mutants ${target.id} (${sliceRef.shardIndex}/${sliceRef.shardCount}) complete: caught=${classified.caughtIds.length} unviable=${classified.unviableIds.length} survived=${classified.missedIds.length} timeout=${classified.timeoutIds.length} infra=${classified.infraErrorIds.length} untested=${classified.untestedIds.length}`,
        )

        const finalSlice: SliceManifest = {
          targetId: target.id,
          mode: "nextest",
          package: target.package,
          file: target.file,
          examineRegex: target.examineRegex,
          excludeRegexes: target.excludeRegexes,
          shardIndex: sliceRef.shardIndex,
          shardCount: sliceRef.shardCount,
          sharding: sliceRef.shardCount > 1 ? SHARDING_STRATEGY : "single",
          testPackages: target.testPackages,
          cargoFeatures: target.cargoFeatures,
          cargoTargets: target.cargoTargets,
          nextestProfile: NEXTEST_MUTANTS_PROFILE,
          nextestConfig: NEXTEST_MUTANTS_CONFIG_REL,
          nextestFilter: target.nextestFilter,
          reachingReason: target.reachingReason,
          excludedTests: target.excludedTests,
          timeoutMultiplier: target.timeoutMultiplier,
          minimumTestTimeoutSeconds: target.minimumTestTimeoutSeconds,
          buildTimeoutSeconds: target.buildTimeoutSeconds,
          discoveredIds,
          assignedIds,
          caughtIds: classified.caughtIds,
          verusKilledIds: [],
          verusKillEvidence: [],
          equivalentVerifiedIds: [],
          equivalentEvidence: [],
          missedIds: classified.missedIds,
          timeoutIds: classified.timeoutIds,
          unviableIds: classified.unviableIds,
          unviableEvidence: classified.unviableEvidence,
          infraErrorIds: classified.infraErrorIds,
          duplicateOutcomeIds: classified.duplicateOutcomeIds,
          unknownOutcomeIds: classified.unknownOutcomeIds,
          untestedIds: classified.untestedIds,
          baseline: {
            summary: "Success",
            buildSeconds: buildRun.durationSeconds,
            testSeconds: testRun.durationSeconds,
            buildExitCode: buildRun.exitCode,
            testExitCode: testRun.exitCode,
            verusVerifiedCount: null,
          },
          derivedTestTimeoutSeconds: derivedTimeout,
          requiredCaught,
          workingTreeCleanAfter,
          deadlineExceeded: mutantsRun.timedOut,
          exitCode: mutantsRun.exitCode,
          cargoMutantsVersion: outcomes?.cargo_mutants_version ?? null,
          verusVersion: null,
          errors: [],
        }
        const projected = toPublicSliceManifest(finalSlice, target, extraPublicErrorCodes)
        return {
          publicSlice: projected.publicSlice,
          privateDetails: {
            slice: { ...finalSlice, errors: [...extraPrivateErrors, ...projected.privateErrors] },
            privateErrors: [...extraPrivateErrors, ...projected.privateErrors],
            cargoMutantsLogExcerpt,
          },
        }
      }),
    privateWorkDir =>
      Effect.sync(() => {
        try {
          rmSync(privateWorkDir, { recursive: true, force: true })
        } catch {
          return
        }
      }),
  )
}

export interface VerifyOptions {
  readonly expectedCommitSha?: string | null
  readonly expectedKeyFingerprint?: string | null
  readonly privateReportErrorsByShard?: ReadonlyMap<string, string> | null
  readonly planResult?: string | null
  readonly shardsResult?: string | null
  readonly verusResult?: string | null
  readonly writeBucket?: number | null
  readonly bucketCount?: number
  readonly epochDay?: number | null
  readonly generatedAt?: string
  readonly historyStatus?: HistoryStatus
  readonly priorManifests?: readonly RunCoverageManifest[]
  readonly rawFileInventory?: Readonly<Record<string, readonly string[]>> | null
  readonly targets?: readonly MutantTargetSpec[]
  readonly shards?: readonly MutantShardSpec[]
  readonly equivalentMutants?: readonly EquivalentMutantSpec[]
}

interface CompletedBucketObservation {
  readonly bucket: number
  readonly epochDay: number
  readonly dateUtc: string
  readonly commitSha: string
  readonly generatedAt: string
  readonly passed: boolean
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value)
}

function isValidCommitSha(value: unknown): value is string {
  return typeof value === "string" && COMMIT_SHA_RE.test(value)
}

function isValidOutcomeEntry(entry: unknown): entry is OutcomeEntry {
  if (!isPlainObject(entry)) return false
  if (typeof entry.summary !== "string" || entry.summary.trim() === "") return false
  if (
    entry.phase_results !== undefined &&
    (!Array.isArray(entry.phase_results) ||
      !entry.phase_results.every(
        phase => isPlainObject(phase) && typeof phase.phase === "string" && phase.phase.trim() !== "",
      ))
  ) {
    return false
  }
  if (entry.scenario === "Baseline") return true
  if (!isPlainObject(entry.scenario)) return false
  const mutant = entry.scenario.Mutant
  return isPlainObject(mutant) && typeof mutant.name === "string" && mutant.name.trim() !== ""
}

export function parseOutcomesJson(raw: unknown): OutcomesJson | null {
  if (!isPlainObject(raw) || !Array.isArray(raw.outcomes)) return null
  if (!raw.outcomes.every(isValidOutcomeEntry)) return null
  return raw as unknown as OutcomesJson
}

export function parsePriorManifest(raw: unknown): RunCoverageManifest | null {
  if (!isPlainObject(raw)) return null
  if (raw.schemaVersion !== PUBLIC_MANIFEST_SCHEMA_VERSION) return null
  if (typeof raw.ok !== "boolean") return null
  if (typeof raw.generatedAt !== "string" || !Number.isFinite(Date.parse(raw.generatedAt))) return null
  if (raw.planResult !== null && raw.planResult !== undefined && typeof raw.planResult !== "string") return null
  if (raw.shardsResult !== null && raw.shardsResult !== undefined && typeof raw.shardsResult !== "string") return null
  if (raw.verusResult !== null && raw.verusResult !== undefined && typeof raw.verusResult !== "string") return null
  if (raw.epochDay !== null && raw.epochDay !== undefined && !isValidEpochDay(raw.epochDay)) return null
  if (!isPlainObject(raw.rotation)) return null
  if (typeof raw.rotation.targetId !== "string") return null
  if (typeof raw.rotation.bucketCount !== "number" || !Number.isInteger(raw.rotation.bucketCount) || raw.rotation.bucketCount < 1) {
    return null
  }
  if (
    raw.rotation.writeBucket !== null &&
    (typeof raw.rotation.writeBucket !== "number" || !Number.isInteger(raw.rotation.writeBucket))
  ) {
    return null
  }
  if (typeof raw.rotation.partialNight !== "boolean") return null
  if (
    raw.expectedCommitSha !== null &&
    raw.expectedCommitSha !== undefined &&
    !isValidCommitSha(raw.expectedCommitSha)
  ) {
    return null
  }
  if (!Array.isArray(raw.commitShas) || !raw.commitShas.every(isValidCommitSha)) {
    return null
  }
  if (!Array.isArray(raw.targets)) return null
  const seenPriorTargets = new Set<string>()
  for (const target of raw.targets) {
    if (!isPlainObject(target)) return null
    if (typeof target.targetId !== "string" || seenPriorTargets.has(target.targetId)) return null
    seenPriorTargets.add(target.targetId)
    if (typeof target.ok !== "boolean") return null
    if (typeof target.fullyTested !== "boolean") return null
    for (const field of ["discoveredTotal", "assignedTotal", "checkedTotal", "missed", "timeout", "infraErrors", "untested"] as const) {
      const value = target[field]
      if (typeof value !== "number" || !Number.isInteger(value) || value < 0) return null
    }
    if (typeof target.shardsExpected !== "number" || !Number.isInteger(target.shardsExpected) || target.shardsExpected < 0) {
      return null
    }
    if (
      !Array.isArray(target.shardsScheduled) ||
      !target.shardsScheduled.every(
        (idx: unknown): idx is number => typeof idx === "number" && Number.isInteger(idx) && idx >= 0,
      )
    ) {
      return null
    }
    if (
      !Array.isArray(target.shardsPresent) ||
      !target.shardsPresent.every(
        (idx: unknown): idx is number => typeof idx === "number" && Number.isInteger(idx) && idx >= 0,
      )
    ) {
      return null
    }
  }
  return raw as unknown as RunCoverageManifest
}

function expectedAssignedCountForShards(
  discoveredTotal: number,
  shardIndices: readonly number[],
  shardCount: number,
): number {
  let total = 0
  for (const idx of shardIndices) {
    if (idx < discoveredTotal) {
      total += Math.floor((discoveredTotal - 1 - idx) / shardCount) + 1
    }
  }
  return total
}

export function extractCompletedBuckets(
  manifest: Pick<
    RunCoverageManifest,
    | "ok"
    | "expectedCommitSha"
    | "commitShas"
    | "planResult"
    | "shardsResult"
    | "verusResult"
    | "epochDay"
    | "generatedAt"
    | "rotation"
    | "targets"
  >,
  writeShardCount: number,
  bucketCount: number = WRITE_ROTATION_BUCKETS,
): readonly CompletedBucketObservation[] {
  if (!isPlainObject(manifest)) return []
  if (
    !Array.isArray(manifest.commitShas) ||
    manifest.commitShas.length !== 1 ||
    !isValidCommitSha(manifest.commitShas[0])
  ) {
    return []
  }
  if (
    manifest.expectedCommitSha !== null &&
    manifest.expectedCommitSha !== undefined &&
    manifest.expectedCommitSha !== manifest.commitShas[0]
  ) {
    return []
  }
  if (manifest.planResult !== "success") return []
  if (manifest.shardsResult !== "success" && manifest.shardsResult !== "failure") return []
  if (manifest.ok === true && (manifest.shardsResult !== "success" || manifest.verusResult !== "success")) return []
  if (
    !isPlainObject(manifest.rotation) ||
    manifest.rotation.targetId !== ROTATED_TARGET_ID ||
    manifest.rotation.bucketCount !== bucketCount
  ) {
    return []
  }
  const declaredBucket = manifest.rotation.writeBucket
  if (
    declaredBucket !== null &&
    (typeof declaredBucket !== "number" ||
      !Number.isInteger(declaredBucket) ||
      declaredBucket < 0 ||
      declaredBucket >= bucketCount)
  ) {
    return []
  }
  if (!Array.isArray(manifest.targets)) return []
  const seenTargets = new Set<string>()
  for (const target of manifest.targets) {
    if (!isPlainObject(target) || typeof target.targetId !== "string") return []
    if (seenTargets.has(target.targetId)) return []
    seenTargets.add(target.targetId)
  }
  const writeTarget = manifest.targets.find(target => target.targetId === ROTATED_TARGET_ID)
  if (!writeTarget || writeTarget.fullyTested !== true) return []
  if (
    typeof writeTarget.discoveredTotal !== "number" ||
    !Number.isInteger(writeTarget.discoveredTotal) ||
    writeTarget.discoveredTotal <= 0 ||
    typeof writeTarget.assignedTotal !== "number" ||
    !Number.isInteger(writeTarget.assignedTotal) ||
    writeTarget.assignedTotal <= 0 ||
    typeof writeTarget.checkedTotal !== "number" ||
    !Number.isInteger(writeTarget.checkedTotal) ||
    writeTarget.checkedTotal !== writeTarget.assignedTotal ||
    typeof writeTarget.untested !== "number" ||
    !Number.isInteger(writeTarget.untested) ||
    writeTarget.untested !== 0 ||
    typeof writeTarget.infraErrors !== "number" ||
    !Number.isInteger(writeTarget.infraErrors) ||
    writeTarget.infraErrors !== 0 ||
    typeof writeTarget.timeout !== "number" ||
    !Number.isInteger(writeTarget.timeout) ||
    writeTarget.timeout !== 0 ||
    typeof writeTarget.missed !== "number" ||
    !Number.isInteger(writeTarget.missed) ||
    writeTarget.missed < 0
  ) {
    return []
  }
  if (writeTarget.ok !== (writeTarget.missed === 0)) return []
  if (manifest.ok === true && writeTarget.ok !== true) return []
  if (manifest.shardsResult === "success" && writeTarget.ok !== true) return []
  if (writeTarget.shardsExpected !== writeShardCount) return []
  const writePassed = writeTarget.ok === true && writeTarget.missed === 0
  const scheduledList = writeTarget.shardsScheduled
  if (
    !Array.isArray(scheduledList) ||
    !scheduledList.every(
      (idx: unknown): idx is number => typeof idx === "number" && Number.isInteger(idx) && idx >= 0,
    )
  ) {
    return []
  }
  const presentList = writeTarget.shardsPresent
  if (
    !Array.isArray(presentList) ||
    !presentList.every(
      (idx: unknown): idx is number => typeof idx === "number" && Number.isInteger(idx) && idx >= 0,
    )
  ) {
    return []
  }
  let resolvedEpochDay: number | null = null
  if (manifest.epochDay !== null && manifest.epochDay !== undefined) {
    if (!isValidEpochDay(manifest.epochDay)) return []
    resolvedEpochDay = manifest.epochDay
  } else if (typeof manifest.generatedAt === "string") {
    const parsedMs = Date.parse(manifest.generatedAt)
    if (Number.isFinite(parsedMs)) {
      const candidateDay = rotationDayUtc(parsedMs)
      if (isValidEpochDay(candidateDay)) {
        resolvedEpochDay = candidateDay
      }
    }
  }
  if (resolvedEpochDay === null) return []
  const scheduledSet = new Set<number>(scheduledList)
  const presentSet = new Set<number>(presentList)
  if (scheduledSet.size !== scheduledList.length || presentSet.size !== presentList.length) {
    return []
  }
  const expectedAssigned = expectedAssignedCountForShards(
    writeTarget.discoveredTotal,
    scheduledList,
    writeShardCount,
  )
  if (writeTarget.assignedTotal !== expectedAssigned || writeTarget.checkedTotal !== expectedAssigned) {
    return []
  }
  const buckets = partitionIndicesIntoBuckets(writeShardCount, bucketCount)
  const sameIndexSet = (expected: readonly number[], actual: ReadonlySet<number>): boolean =>
    actual.size === expected.length && expected.every(idx => actual.has(idx))
  const completed: CompletedBucketObservation[] = []
  if (declaredBucket !== null) {
    const indices = buckets[declaredBucket]!
    if (indices.length > 0 && sameIndexSet(indices, scheduledSet) && sameIndexSet(indices, presentSet)) {
      completed.push({
        bucket: declaredBucket,
        epochDay: resolvedEpochDay,
        dateUtc: epochDayToIsoDate(resolvedEpochDay),
        commitSha: manifest.commitShas[0]!,
        generatedAt: manifest.generatedAt,
        passed: writePassed,
      })
    }
    return completed
  }
  if (manifest.rotation.partialNight !== false) return []
  const allIndices = Array.from({ length: writeShardCount }, (_, idx) => idx)
  if (!sameIndexSet(allIndices, scheduledSet) || !sameIndexSet(allIndices, presentSet)) {
    return []
  }
  for (let bucket = 0; bucket < buckets.length; bucket += 1) {
    const indices = buckets[bucket]!
    if (indices.length === 0) continue
    completed.push({
      bucket,
      epochDay: resolvedEpochDay,
      dateUtc: epochDayToIsoDate(resolvedEpochDay),
      commitSha: manifest.commitShas[0]!,
      generatedAt: manifest.generatedAt,
      passed: writePassed,
    })
  }
  return completed
}

export function computeBucketCoverageStatuses(
  manifests: readonly Pick<
    RunCoverageManifest,
    | "ok"
    | "expectedCommitSha"
    | "commitShas"
    | "planResult"
    | "shardsResult"
    | "verusResult"
    | "epochDay"
    | "generatedAt"
    | "rotation"
    | "targets"
  >[],
  nowEpochDay: number | null,
  writeShardCount: number,
  bucketCount: number = WRITE_ROTATION_BUCKETS,
): readonly BucketCoverageStatus[] {
  const buckets = partitionIndicesIntoBuckets(writeShardCount, bucketCount)
  const validNowEpochDay = isValidEpochDay(nowEpochDay) ? nowEpochDay : null
  const latestByBucket = new Map<number, CompletedBucketObservation>()
  for (const manifest of manifests) {
    for (const obs of extractCompletedBuckets(manifest, writeShardCount, bucketCount)) {
      if (validNowEpochDay !== null && obs.epochDay > validNowEpochDay) continue
      const existing = latestByBucket.get(obs.bucket)
      if (
        !existing ||
        obs.epochDay > existing.epochDay ||
        (obs.epochDay === existing.epochDay && obs.generatedAt > existing.generatedAt)
      ) {
        latestByBucket.set(obs.bucket, obs)
      }
    }
  }
  return buckets.map((indices, bucket) => {
    const best = latestByBucket.get(bucket) ?? null
    const ageNights =
      best !== null && validNowEpochDay !== null ? validNowEpochDay - best.epochDay : null
    const stale = best === null || (ageNights !== null && ageNights > bucketCount)
    return {
      bucket,
      shardIds: indices.map(idx => `${ROTATED_TARGET_ID}-${idx}`),
      lastCompleteDateUtc: best?.dateUtc ?? null,
      lastCompleteCommitSha: best?.commitSha ?? null,
      lastCompleteEpochDay: best?.epochDay ?? null,
      lastCompletePassed: best?.passed ?? null,
      ageNights,
      stale,
    }
  })
}

export function verifyRunManifests(
  shardManifests: readonly PublicShardManifest[],
  options: VerifyOptions = {},
): RunCoverageManifest {
  const expectedCommitSha = options.expectedCommitSha ?? null
  const expectedKeyFingerprint = options.expectedKeyFingerprint ?? null
  const privateReportErrorsByShard = options.privateReportErrorsByShard ?? null
  const planResult = options.planResult ?? null
  const shardsResult = options.shardsResult ?? null
  const verusResult = options.verusResult ?? null
  const bucketCount = options.bucketCount ?? WRITE_ROTATION_BUCKETS
  const writeBucket = options.writeBucket ?? null
  const generatedAt = options.generatedAt ?? new Date().toISOString()
  const parsedGeneratedMs = Date.parse(generatedAt)
  const rawEpochDay =
    options.epochDay !== undefined
      ? options.epochDay
      : Number.isFinite(parsedGeneratedMs)
        ? rotationDayUtc(parsedGeneratedMs)
        : null
  const epochDay = isValidEpochDay(rawEpochDay) ? rawEpochDay : null
  const dateUtc = epochDay !== null ? epochDayToIsoDate(epochDay) : null
  const historyStatus: HistoryStatus = options.historyStatus ?? "ok"
  const priorManifests = options.priorManifests ?? []
  const rawFileInventory = options.rawFileInventory ?? null
  const targets = options.targets ?? MUTANT_TARGETS
  const allShards = options.shards ?? MUTANT_SHARDS
  const equivalentSpecs = options.equivalentMutants ?? EQUIVALENT_MUTANTS

  const errors: string[] = []
  const pushUniqueError = (err: string) => {
    if (!errors.includes(err)) errors.push(err)
  }

  if (rawEpochDay !== null && !isValidEpochDay(rawEpochDay)) {
    pushUniqueError(`invalid epochDay: ${rawEpochDay}`)
  }
  if (!Number.isInteger(bucketCount) || bucketCount < 1) {
    pushUniqueError(`invalid rotation bucketCount: ${bucketCount}`)
  }
  if (
    writeBucket !== null &&
    (!Number.isInteger(writeBucket) || writeBucket < 0 || writeBucket >= bucketCount)
  ) {
    pushUniqueError(`invalid writeBucket '${writeBucket}' for bucketCount ${bucketCount}`)
  }

  if (planResult !== null && planResult !== "success") {
    pushUniqueError(`mutants-plan job ended '${planResult}'`)
  }
  if (shardsResult !== null && shardsResult !== "success") {
    pushUniqueError(`mutants-shard matrix job ended '${shardsResult}'`)
  }
  if (verusResult !== null && verusResult !== "success") {
    pushUniqueError(`mutants-verus job ended '${verusResult}'`)
  }

  const validBucketSelection =
    writeBucket !== null && Number.isInteger(writeBucket) && writeBucket >= 0 && writeBucket < bucketCount
      ? writeBucket
      : null
  const shards =
    validBucketSelection === null
      ? allShards
      : allShards.filter(shard => isShardSelectedForWriteBucket(shard, validBucketSelection, bucketCount))
  const deferredShardIds =
    validBucketSelection === null
      ? []
      : allShards
          .filter(shard => !isShardSelectedForWriteBucket(shard, validBucketSelection, bucketCount))
          .map(shard => shard.id)
          .sort()

  const expectedShardIds = shards.map(shard => shard.id)
  const expectedShardMap = new Map(shards.map(shard => [shard.id, shard]))
  const targetMap = new Map(targets.map(target => [target.id, target]))
  const seenShardIds = new Set<string>()
  const healthyShardIds = new Set<string>()
  const duplicateShardIds = new Set<string>()
  const commitShas = new Set<string>()
  const slicesByTarget = new Map<string, PublicSliceManifest[]>()
  const verifiedEquivalentsByTargetFile = new Map<string, number>()

  for (const manifest of shardManifests) {
    if (!isPlainObject(manifest) || !hasOnlyKeys(manifest as unknown as Record<string, unknown>, PUBLIC_SHARD_MANIFEST_KEYS)) {
      const safeLabel =
        isPlainObject(manifest) && typeof manifest.shardId === "string" && expectedShardMap.has(manifest.shardId)
          ? manifest.shardId
          : "unknown"
      if (safeLabel !== "unknown") {
        duplicateShardIds.add(safeLabel)
        healthyShardIds.delete(safeLabel)
      }
      pushUniqueError(`shard ${safeLabel}: manifest contains unexpected fields`)
      continue
    }
    const expectedShard = typeof manifest.shardId === "string" ? expectedShardMap.get(manifest.shardId) : undefined
    if (!expectedShard) {
      pushUniqueError("unexpected or malformed shard manifest")
      continue
    }
    const shardId = expectedShard.id
    let shardHealthy = true
    if (manifest.schemaVersion !== PUBLIC_MANIFEST_SCHEMA_VERSION) {
      pushUniqueError(`shard ${shardId}: unsupported schemaVersion`)
      shardHealthy = false
    }
    if (!isValidCommitSha(manifest.commitSha)) {
      pushUniqueError(`shard ${shardId}: invalid commitSha`)
      shardHealthy = false
    } else {
      commitShas.add(manifest.commitSha)
      if (expectedCommitSha !== null && manifest.commitSha !== expectedCommitSha) {
        pushUniqueError(`shard ${shardId}: commitSha ${manifest.commitSha} != expected ${expectedCommitSha}`)
        shardHealthy = false
      }
    }
    if (manifest.runner !== expectedShard.runner) {
      pushUniqueError(`shard ${shardId}: runner mismatch`)
      shardHealthy = false
    }
    if (seenShardIds.has(shardId)) {
      pushUniqueError(`duplicate shard manifest: ${shardId}`)
      duplicateShardIds.add(shardId)
      healthyShardIds.delete(shardId)
      continue
    }
    seenShardIds.add(shardId)

    const reportMeta = manifest.privateReport
    if (
      !isPlainObject(reportMeta) ||
      !hasOnlyKeys(reportMeta as unknown as Record<string, unknown>, PRIVATE_REPORT_META_KEYS) ||
      reportMeta.filename !== PRIVATE_REPORT_FILENAME ||
      reportMeta.format !== ENCRYPTED_REPORT_FORMAT ||
      reportMeta.alg !== ENCRYPTED_REPORT_ALG ||
      typeof reportMeta.keyFingerprint !== "string" ||
      !/^[a-f0-9]{64}$/.test(reportMeta.keyFingerprint) ||
      typeof reportMeta.sha256 !== "string" ||
      !/^[a-f0-9]{64}$/.test(reportMeta.sha256) ||
      typeof reportMeta.bytes !== "number" ||
      !Number.isInteger(reportMeta.bytes) ||
      reportMeta.bytes <= 0
    ) {
      pushUniqueError(`shard ${shardId}: missing or invalid encrypted private report metadata`)
      shardHealthy = false
    } else if (expectedKeyFingerprint && reportMeta.keyFingerprint !== expectedKeyFingerprint) {
      pushUniqueError(`shard ${shardId}: encrypted report keyFingerprint mismatch`)
      shardHealthy = false
    }
    const fileError = privateReportErrorsByShard?.get(shardId)
    if (fileError) {
      pushUniqueError(`shard ${shardId}: ${fileError}`)
      shardHealthy = false
    }

    if (manifest.completed !== true) {
      pushUniqueError(`shard ${shardId}: did not complete all slices`)
      shardHealthy = false
    }
    if (manifest.deadlineExceeded !== false) {
      pushUniqueError(`shard ${shardId}: exceeded soft deadline or missing boolean deadlineExceeded`)
      shardHealthy = false
    }

    const expectedKeys = new Set(
      expectedShard.slices.map(ref => `${ref.targetId}:${ref.shardIndex}/${ref.shardCount}`),
    )
    if (!Array.isArray(manifest.slices)) {
      pushUniqueError(`shard ${shardId}: missing slices array`)
      continue
    }
    for (const slice of manifest.slices) {
      if (
        !isPlainObject(slice) ||
        typeof slice.targetId !== "string" ||
        typeof slice.shardIndex !== "number" ||
        !Number.isInteger(slice.shardIndex) ||
        slice.shardIndex < 0 ||
        typeof slice.shardCount !== "number" ||
        !Number.isInteger(slice.shardCount) ||
        slice.shardCount <= 0 ||
        slice.shardIndex >= slice.shardCount
      ) {
        pushUniqueError(`shard ${shardId}: malformed slice entry`)
        shardHealthy = false
        continue
      }
      const targetSpec = targetMap.get(slice.targetId)
      if (!targetSpec) {
        pushUniqueError(`shard ${shardId}: unknown target`)
        shardHealthy = false
        continue
      }
      const key = `${targetSpec.id}:${slice.shardIndex}/${slice.shardCount}`
      if (!expectedKeys.has(key)) {
        pushUniqueError(`shard ${shardId}: unexpected slice for ${targetSpec.id}`)
        shardHealthy = false
        continue
      }
      const bucket = slicesByTarget.get(targetSpec.id) ?? []
      bucket.push(slice as unknown as PublicSliceManifest)
      slicesByTarget.set(targetSpec.id, bucket)

      if (slice.mode === "verus" && slice.shardIndex === 0) {
        const prev = verifiedEquivalentsByTargetFile.get(targetSpec.file) ?? 0
        verifiedEquivalentsByTargetFile.set(targetSpec.file, prev + safeNonNegInt(slice.equivalentVerifiedCount))
      }
    }
    if (shardHealthy && !duplicateShardIds.has(shardId)) {
      healthyShardIds.add(shardId)
    }
  }

  for (const expectedId of expectedShardIds) {
    if (!seenShardIds.has(expectedId)) {
      pushUniqueError(`missing shard manifest: ${expectedId}`)
    }
  }

  if (commitShas.size > 1) {
    pushUniqueError(`shard manifests span multiple commits: ${[...commitShas].sort().join(", ")}`)
  }

  let totalRawFileMutants = 0
  let totalEquivalentMutants = 0
  let totalEquivalentPresent = 0
  let totalEquivalentVerified = 0
  const expectedDiscoveredByTarget = new Map<string, readonly string[]>()
  const invalidInventoryFiles = new Set<string>()

  if (rawFileInventory !== null) {
    for (const { file } of uniqueMutatedFiles(targets)) {
      const fileTargets = targets.filter(t => t.file === file)
      const label = fileTargets.map(t => t.id).join("+")
      const raw = rawFileInventory[file]
      if (!raw || raw.length === 0) {
        pushUniqueError(`canonical inventory missing mutants for target group ${label}`)
        invalidInventoryFiles.add(file)
        continue
      }
      totalRawFileMutants += raw.length
      const activeUnion = new Set<string>()
      let multiTargetCount = 0
      for (const target of fileTargets) {
        const matched = filterTargetMutants(raw, target)
        expectedDiscoveredByTarget.set(target.id, matched)
        for (const id of matched) {
          if (activeUnion.has(id)) multiTargetCount += 1
          activeUnion.add(id)
        }
      }
      if (multiTargetCount > 0) {
        pushUniqueError(`${label}: ${multiTargetCount} mutant(s) matched multiple targets`)
        invalidInventoryFiles.add(file)
      }
      const equivalentUnion = new Set<string>()
      const fileSpecs = equivalentSpecs.filter(e => e.file === file)
      let missingEquivCount = 0
      let duplicateInventoryEquivCount = 0
      let duplicateSpecCount = 0
      let overlapEquivCount = 0
      for (const spec of fileSpecs) {
        const exactMatches = raw.filter(id => id === spec.name)
        if (exactMatches.length === 0) {
          missingEquivCount += 1
        } else if (exactMatches.length > 1) {
          duplicateInventoryEquivCount += 1
        } else {
          totalEquivalentPresent += 1
        }
        if (equivalentUnion.has(spec.name)) duplicateSpecCount += 1
        if (activeUnion.has(spec.name)) overlapEquivCount += 1
        equivalentUnion.add(spec.name)
      }
      if (missingEquivCount > 0) {
        pushUniqueError(
          `${label}: ${missingEquivCount} declared equivalent mutant(s) matched 0 entries in canonical inventory; update EQUIVALENT_MUTANTS in scripts/ci/mutants.ts`,
        )
      }
      if (duplicateInventoryEquivCount > 0) {
        pushUniqueError(`${label}: ${duplicateInventoryEquivCount} declared equivalent mutant(s) matched multiple inventory entries`)
      }
      if (duplicateSpecCount > 0) {
        pushUniqueError(`${label}: ${duplicateSpecCount} duplicate declared equivalent mutant entry(ies)`)
      }
      if (overlapEquivCount > 0) {
        pushUniqueError(`${label}: ${overlapEquivCount} mutant(s) are both active and declared equivalent`)
      }
      const verifiedForFile = Math.min(fileSpecs.length, verifiedEquivalentsByTargetFile.get(file) ?? 0)
      if (verifiedForFile < fileSpecs.length) {
        pushUniqueError(
          `${label}: only ${verifiedForFile}/${fileSpecs.length} declared equivalent mutant(s) were verified by Verus`,
        )
      }
      totalEquivalentMutants += equivalentUnion.size
      totalEquivalentVerified += verifiedForFile
      const unaccountedCount = raw.filter(id => !activeUnion.has(id) && !equivalentUnion.has(id)).length
      if (unaccountedCount > 0) {
        pushUniqueError(
          `${label}: ${unaccountedCount} mutant(s) neither assigned to a target nor declared equivalent`,
        )
        invalidInventoryFiles.add(file)
      }
    }
  } else {
    const filesWithSpecs = [...new Set(equivalentSpecs.map(s => s.file))]
    for (const file of filesWithSpecs) {
      const fileSpecs = equivalentSpecs.filter(s => s.file === file)
      const label = targets.filter(t => t.file === file).map(t => t.id).join("+") || "equivalent"
      const verifiedForFile = Math.min(fileSpecs.length, verifiedEquivalentsByTargetFile.get(file) ?? 0)
      if (verifiedForFile < fileSpecs.length) {
        pushUniqueError(
          `${label}: only ${verifiedForFile}/${fileSpecs.length} declared equivalent mutant(s) were verified by Verus`,
        )
      }
      totalEquivalentMutants += fileSpecs.length
      totalEquivalentVerified += verifiedForFile
    }
  }

  const targetSummaries: TargetCoverageSummary[] = []
  let totalDiscovered = 0
  let totalAssigned = 0
  let totalViableTested = 0
  let totalChecked = 0
  let totalCaught = 0
  let totalVerusKilled = 0
  let totalMissed = 0
  let totalTimeout = 0
  let totalUnviable = 0
  let totalInfraErrors = 0
  let totalUntested = 0

  for (const target of targets) {
    const targetSlices = [...(slicesByTarget.get(target.id) ?? [])].sort((a, b) => a.shardIndex - b.shardIndex)
    const shardsPresent = targetSlices.map(slice => slice.shardIndex)
    const expectedIndices = [
      ...new Set(
        shards
          .flatMap(shard => shard.slices)
          .filter(slice => slice.targetId === target.id)
          .map(slice => slice.shardIndex),
      ),
    ].sort((a, b) => a - b)
    const expectedIndexSet = new Set(expectedIndices)
    const deferredIndices = Array.from({ length: target.shardCount }, (_, index) => index).filter(
      index => !expectedIndexSet.has(index),
    )
    if (
      shardsPresent.length !== expectedIndices.length ||
      expectedIndices.some((idx, pos) => shardsPresent[pos] !== idx)
    ) {
      pushUniqueError(
        `${target.id}: shard coverage mismatch (expected [${expectedIndices.join(",")}], got [${shardsPresent.join(",")}])`,
      )
    }

    const externalDiscovered = expectedDiscoveredByTarget.get(target.id) ?? null
    const discoveredTotal = externalDiscovered
      ? externalDiscovered.length
      : safeNonNegInt(targetSlices[0]?.discoveredCount)
    const expectedAssignedPerShard = new Map<number, number>()
    let expectedScheduledTotal = 0
    if (externalDiscovered) {
      for (const idx of expectedIndices) {
        const count = selectShardIds(externalDiscovered, idx, target.shardCount).length
        expectedAssignedPerShard.set(idx, count)
        expectedScheduledTotal += count
      }
    } else {
      expectedScheduledTotal = targetSlices.reduce((sum, slice) => sum + safeNonNegInt(slice.assignedCount), 0)
    }
    const deferredMutantCount = externalDiscovered
      ? Math.max(0, externalDiscovered.length - expectedScheduledTotal)
      : 0

    let targetSliceErrorCount = 0
    let targetTestingIncompleteCount = 0
    for (const slice of targetSlices) {
      const expectedForSlice = externalDiscovered
        ? {
            discoveredCount: externalDiscovered.length,
            assignedCount: expectedAssignedPerShard.get(slice.shardIndex) ?? 0,
          }
        : null
      const state = validatePublicSliceTestingState(slice, target, equivalentSpecs, expectedForSlice)
      for (const err of state.errors) {
        pushUniqueError(err)
        targetSliceErrorCount += 1
      }
      if (state.testingIncomplete) {
        targetTestingIncompleteCount += 1
      }
    }

    const caught = targetSlices.reduce((sum, slice) => sum + safeNonNegInt(slice.caughtCount), 0)
    const verusKilled = targetSlices.reduce((sum, slice) => sum + safeNonNegInt(slice.verusKilledCount), 0)
    const equivalentVerified = targetSlices.reduce((sum, slice) => sum + safeNonNegInt(slice.equivalentVerifiedCount), 0)
    const missed = targetSlices.reduce((sum, slice) => sum + safeNonNegInt(slice.missedCount), 0)
    const timeout = targetSlices.reduce((sum, slice) => sum + safeNonNegInt(slice.timeoutCount), 0)
    const unviable = targetSlices.reduce((sum, slice) => sum + safeNonNegInt(slice.unviableCount), 0)
    const infraErrors = targetSlices.reduce((sum, slice) => sum + safeNonNegInt(slice.infraErrorCount), 0)
    const reportedUntested = targetSlices.reduce((sum, slice) => sum + safeNonNegInt(slice.untestedCount), 0)
    const assignedTotal = targetSlices.reduce((sum, slice) => sum + safeNonNegInt(slice.assignedCount), 0)
    const missingAssignedCount = externalDiscovered ? Math.max(0, expectedScheduledTotal - assignedTotal) : 0
    const untested = reportedUntested + missingAssignedCount
    const viableTestedTotal = caught + verusKilled + missed + timeout
    const checkedTotal = viableTestedTotal + unviable + infraErrors

    if (missingAssignedCount > 0) {
      pushUniqueError(`${target.id}: ${missingAssignedCount} scheduled mutant(s) missing from shard assignments`)
    }
    const requiredCaughtOk =
      target.requiredCaught.length === 0 ||
      (targetSlices.length > 0 &&
        targetSlices.every(
          slice =>
            slice.requiredCaughtOk === true && safeNonNegInt(slice.caughtCount) >= target.requiredCaught.length,
        ))
    if (!requiredCaughtOk) {
      pushUniqueError(`${target.id}: required caught check failed across shards`)
    }

    const baselineSamples = targetSlices
      .map(slice => slice.baseline?.testSeconds)
      .filter((value): value is number => typeof value === "number" && Number.isFinite(value))
    const timeoutSamples = targetSlices
      .map(slice => slice.derivedTestTimeoutSeconds)
      .filter((value): value is number => typeof value === "number" && Number.isFinite(value))

    const expectedTargetShardIds = shards
      .filter(shard => shard.slices.some(slice => slice.targetId === target.id))
      .map(shard => shard.id)
    const targetFullyTested =
      commitShas.size === 1 &&
      (expectedCommitSha === null || commitShas.has(expectedCommitSha)) &&
      shardsPresent.length === expectedIndices.length &&
      expectedIndices.every((idx, pos) => shardsPresent[pos] === idx) &&
      expectedTargetShardIds.every(id => healthyShardIds.has(id)) &&
      !invalidInventoryFiles.has(target.file) &&
      discoveredTotal > 0 &&
      missingAssignedCount === 0 &&
      untested === 0 &&
      infraErrors === 0 &&
      timeout === 0 &&
      checkedTotal === assignedTotal &&
      targetTestingIncompleteCount === 0

    const targetOk =
      targetFullyTested &&
      missed === 0 &&
      targetSliceErrorCount === 0 &&
      requiredCaughtOk

    targetSummaries.push({
      targetId: target.id,
      mode: target.mode,
      package: target.package,
      discoveredTotal,
      assignedTotal,
      viableTestedTotal,
      checkedTotal,
      caught,
      verusKilled,
      equivalentVerified,
      missed,
      timeout,
      unviable,
      infraErrors,
      untested,
      shardsExpected: target.shardCount,
      shardsScheduled: expectedIndices,
      shardsDeferred: deferredIndices,
      shardsPresent,
      deferredMutantCount,
      maxBaselineTestSeconds: baselineSamples.length > 0 ? Number(Math.max(...baselineSamples).toFixed(3)) : null,
      maxDerivedTestTimeoutSeconds: timeoutSamples.length > 0 ? Math.max(...timeoutSamples) : null,
      requiredCaughtOk,
      fullyTested: targetFullyTested,
      ok: targetOk,
    })

    totalDiscovered += discoveredTotal
    totalAssigned += assignedTotal
    totalViableTested += viableTestedTotal
    totalChecked += checkedTotal
    totalCaught += caught
    totalVerusKilled += verusKilled
    totalMissed += missed
    totalTimeout += timeout
    totalUnviable += unviable
    totalInfraErrors += infraErrors
    totalUntested += untested
  }

  const ok =
    errors.length === 0 &&
    totalUntested === 0 &&
    totalInfraErrors === 0 &&
    totalMissed === 0 &&
    totalTimeout === 0 &&
    totalChecked === totalAssigned &&
    targetSummaries.every(target => target.ok)

  const writeTarget = targets.find(target => target.id === ROTATED_TARGET_ID)
  const sortedCommitShas = [...commitShas].sort()
  const baseManifest = {
    schemaVersion: PUBLIC_MANIFEST_SCHEMA_VERSION,
    expectedCommitSha,
    planResult,
    shardsResult,
    verusResult,
    epochDay,
    dateUtc,
    rotation: {
      targetId: ROTATED_TARGET_ID,
      bucketCount,
      writeBucket: validBucketSelection,
      partialNight: deferredShardIds.length > 0,
    },
    commitShas: sortedCommitShas,
    generatedAt,
    totalRawFileMutants: rawFileInventory !== null ? totalRawFileMutants : totalDiscovered + totalEquivalentMutants,
    totalEquivalentMutants,
    totalEquivalentVerified,
    totalDiscovered,
    totalAssigned,
    totalViableTested,
    totalChecked,
    totalCaught,
    totalVerusKilled,
    totalMissed,
    totalTimeout,
    totalUnviable,
    totalInfraErrors,
    totalUntested,
    shardsExpected: expectedShardIds,
    shardsPresent: [...seenShardIds].sort(),
    shardsDeferred: deferredShardIds,
    historyStatus,
    equivalentSummary: {
      declaredCount: totalEquivalentMutants,
      presentCount: totalEquivalentPresent,
      verifiedByVerusCount: totalEquivalentVerified,
    },
    targets: targetSummaries,
    errors,
    ok,
  }
  const bucketCoverage =
    writeTarget && Number.isInteger(bucketCount) && bucketCount >= 1
      ? computeBucketCoverageStatuses([baseManifest, ...priorManifests], epochDay, writeTarget.shardCount, bucketCount)
      : []

  return {
    ...baseManifest,
    bucketCoverage,
  }
}

export function renderCoverageMarkdown(manifest: RunCoverageManifest): string {
  const scopeLine = manifest.rotation.partialNight
    ? `partial night — \`${manifest.rotation.targetId}\` bucket ${manifest.rotation.writeBucket}/${manifest.rotation.bucketCount} (${manifest.shardsPresent.length}/${manifest.shardsExpected.length} scheduled shards present; ${manifest.shardsDeferred.length} \`${manifest.rotation.targetId}\` shard(s) deferred and NOT tested tonight)`
    : `full run — all ${manifest.shardsExpected.length} shards scheduled (${manifest.shardsPresent.length}/${manifest.shardsExpected.length} present)`
  const lines: string[] = [
    "## Nightly Mutation Testing Coverage Manifest",
    "",
    `- **Status:** ${manifest.ok ? "PASS" : "FAIL"}`,
    `- **Scope:** ${scopeLine}`,
    `- **Commit:** ${manifest.commitShas.join(", ") || "none"}`,
    `- **Shards covered tonight:** ${manifest.shardsPresent.length}/${manifest.shardsExpected.length} scheduled (${manifest.shardsDeferred.length} deferred)`,
    `- **File inventory:** ${manifest.totalRawFileMutants} raw mutants (${manifest.totalDiscovered} active, ${manifest.totalEquivalentMutants} proved equivalent [${manifest.totalEquivalentVerified} verified by Verus])`,
    `- **Scheduled active mutants:** scheduled ${manifest.totalAssigned}, checked ${manifest.totalChecked} (viable tested ${manifest.totalViableTested}: caught ${manifest.totalCaught}, Verus killed ${manifest.totalVerusKilled}, survived ${manifest.totalMissed}, timeout ${manifest.totalTimeout}; unviable ${manifest.totalUnviable}; infra errors ${manifest.totalInfraErrors}; untested ${manifest.totalUntested})`,
    "- **Detailed report:** per-mutant outcomes are uploaded only in encrypted shard artifacts (`private-report.enc.json`).",
    "",
    "| Target | Mode | Shards | Scheduled | Caught | Verus Killed | Proved Equivalent | Unviable | Timeout | Survived | Infra | Untested | Deferred | Tested | Status |",
    "|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|---|",
  ]
  for (const target of manifest.targets) {
    const shardCell =
      target.shardsDeferred.length > 0
        ? `${target.shardsPresent.length}/${target.shardsScheduled.length} (${target.shardsDeferred.length} deferred)`
        : `${target.shardsPresent.length}/${target.shardsExpected}`
    lines.push(
      `| \`${target.targetId}\` | ${target.mode} | ${shardCell} | ${target.assignedTotal} | ${target.caught} | ${target.verusKilled} | ${target.equivalentVerified} | ${target.unviable} | ${target.timeout} | ${target.missed} | ${target.infraErrors} | ${target.untested} | ${target.deferredMutantCount} | ${target.fullyTested ? "yes" : "no"} | ${target.ok ? "ok" : "fail"} |`,
    )
  }
  if (manifest.shardsDeferred.length > 0) {
    lines.push(
      "",
      "### Deferred Shards (Not Tested Tonight)",
      "",
      `The following ${manifest.shardsDeferred.length} \`${manifest.rotation.targetId}\` shard(s) were outside bucket ${manifest.rotation.writeBucket}/${manifest.rotation.bucketCount} and were not executed in this run:`,
      "",
      `- ${manifest.shardsDeferred.map(id => `\`${id}\``).join(", ")}`,
    )
  }
  if (manifest.bucketCoverage.length > 0) {
    lines.push(
      "",
      `### \`${manifest.rotation.targetId}\` Rotation Coverage (${manifest.rotation.bucketCount}-Night Cycle)`,
      "",
      "| Bucket | Shards | Last Tested (UTC) | Commit | Age (nights) | Status |",
      "|---:|---|---|---|---:|---|",
    )
    const staleWarnings: string[] = []
    if (manifest.historyStatus === "unavailable") {
      staleWarnings.push(
        "Prior nightly coverage history could not be fetched from GitHub Actions; buckets without a run tonight may be unverified due to unavailable history rather than genuinely uncovered.",
      )
    } else if (manifest.historyStatus === "partial") {
      staleWarnings.push(
        "Prior nightly coverage history was only partially retrieved or contained malformed manifests; missing bucket entries may reflect incomplete history retrieval.",
      )
    }
    for (const entry of manifest.bucketCoverage) {
      const shortCommit = entry.lastCompleteCommitSha ? `\`${entry.lastCompleteCommitSha.slice(0, 10)}\`` : "none"
      const dateCell = entry.lastCompleteDateUtc ?? "none"
      const ageCell = entry.ageNights !== null ? String(entry.ageNights) : "-"
      const statusCell = entry.lastCompleteDateUtc === null
        ? manifest.historyStatus === "unavailable"
          ? "HISTORY UNAVAILABLE"
          : "UNCOVERED"
        : entry.stale
          ? entry.lastCompletePassed === false
            ? `STALE (not passed, >${manifest.rotation.bucketCount} nights)`
            : `STALE (>${manifest.rotation.bucketCount} nights)`
          : entry.lastCompletePassed === false
            ? "tested (not passed)"
            : "ok"
      lines.push(
        `| ${entry.bucket} | ${entry.shardIds.map(id => `\`${id}\``).join(", ")} | ${dateCell} | ${shortCommit} | ${ageCell} | ${statusCell} |`,
      )
      if (entry.lastCompleteDateUtc === null && manifest.historyStatus !== "unavailable") {
        staleWarnings.push(
          `Bucket ${entry.bucket} (${entry.shardIds.join(", ")}) has no completely tested run in retained history.`,
        )
      } else if (entry.lastCompleteDateUtc !== null && entry.stale) {
        staleWarnings.push(
          `Bucket ${entry.bucket} (${entry.shardIds.join(", ")}) has not completed a full test run in more than ${manifest.rotation.bucketCount} nights (last tested: ${entry.lastCompleteDateUtc} at ${entry.lastCompleteCommitSha?.slice(0, 10)}, ${entry.ageNights} nights ago).`,
        )
      }
    }
    if (staleWarnings.length > 0) {
      lines.push(
        "",
        "> [!WARNING]",
        ...staleWarnings.flatMap((warning, idx) => (idx === 0 ? [`> ${warning}`] : [">", `> ${warning}`])),
      )
    }
  }
  if (manifest.errors.length > 0) {
    lines.push("", "### Verification Findings", "")
    for (const err of manifest.errors) {
      lines.push(`- ${err}`)
    }
  }
  lines.push("")
  return lines.join("\n")
}

function findManifestFiles(rootDir: string): string[] {
  if (!existsSync(rootDir)) return []
  const found: string[] = []
  const stack: string[] = [rootDir]
  while (stack.length > 0) {
    const dir = stack.pop()!
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      const full = join(dir, entry.name)
      if (entry.isDirectory()) {
        stack.push(full)
      } else if (entry.isFile() && entry.name === "manifest.json") {
        found.push(full)
      }
    }
  }
  return found.sort()
}

function parseFlag(argv: readonly string[], flag: string): string | undefined {
  const index = argv.indexOf(flag)
  if (index === -1 || index + 1 >= argv.length) return undefined
  return argv[index + 1]
}

export function loadPriorManifests(historyDir: string): {
  readonly manifests: readonly RunCoverageManifest[]
  readonly skippedFiles: readonly string[]
  readonly readError: boolean
} {
  if (!existsSync(historyDir)) return { manifests: [], skippedFiles: [], readError: false }
  const manifests: RunCoverageManifest[] = []
  const skippedFiles: string[] = []
  let entries: string[]
  try {
    entries = readdirSync(historyDir).sort()
  } catch {
    return { manifests: [], skippedFiles: [], readError: true }
  }
  for (const entry of entries) {
    if (!entry.endsWith(".json")) continue
    const full = join(historyDir, entry)
    if (!isRegularFile(full)) continue
    const parsed = Effect.runSync(
      Effect.result(
        Effect.flatMap(readFileText(full), raw =>
          Effect.try({
            try: () => JSON.parse(raw) as unknown,
            catch: () => "invalid-json",
          }),
        ),
      ),
    )
    if (parsed._tag !== "Success") {
      skippedFiles.push(entry)
      continue
    }
    const validated = parsePriorManifest(parsed.success)
    if (validated === null) {
      skippedFiles.push(entry)
      continue
    }
    manifests.push(validated)
  }
  return { manifests, skippedFiles, readError: false }
}

export function runMutantsCli(argv: readonly string[]): Effect.Effect<number, AppError> {
  return Effect.gen(function* () {
    const command = argv[0]
    if (command === "plan") {
      yield* writeLine(
        JSON.stringify(
          {
            schemaVersion: PUBLIC_MANIFEST_SCHEMA_VERSION,
            nextestProfile: NEXTEST_MUTANTS_PROFILE,
            nextestConfig: NEXTEST_MUTANTS_CONFIG_REL,
            sharding: SHARDING_STRATEGY,
            rotation: {
              targetId: ROTATED_TARGET_ID,
              bucketCount: WRITE_ROTATION_BUCKETS,
            },
            shards: MUTANT_SHARDS,
            targets: MUTANT_TARGETS,
            equivalentMutants: EQUIVALENT_MUTANTS,
          },
          null,
          2,
        ),
      )
      return 0
    }

    if (command === "plan-matrix") {
      const mode = parseFlag(argv.slice(1), "--mode") ?? "rotate"
      const nowRaw = parseFlag(argv.slice(1), "--now")
      const githubOutput = parseFlag(argv.slice(1), "--github-output")
      let nowMs = Date.now()
      if (nowRaw !== undefined) {
        nowMs = /^\d+$/.test(nowRaw) ? Number(nowRaw) : Date.parse(nowRaw)
        if (!Number.isFinite(nowMs)) {
          return yield* Effect.fail(new ScriptError({ message: `invalid --now: ${nowRaw}`, exitCode: 2 }))
        }
      }
      const parsedMode = parseWriteBucketMode(mode, WRITE_ROTATION_BUCKETS)
      if (!parsedMode) {
        return yield* Effect.fail(
          new ScriptError({
            message: `invalid --mode '${mode}'; expected rotate, all, or 0..${WRITE_ROTATION_BUCKETS - 1}`,
            exitCode: 2,
          }),
        )
      }
      const plan = planMutantsMatrix({ mode, nowMs })
      if (githubOutput) {
        const outputLines = [
          `shards=${JSON.stringify(plan.nextestShards)}`,
          `deferred_shards=${JSON.stringify(plan.deferredShards)}`,
          `write_bucket=${plan.writeBucket === null ? "all" : String(plan.writeBucket)}`,
          `epoch_day=${plan.epochDay}`,
          `date_utc=${plan.dateUtc}`,
        ]
        appendFileSync(githubOutput, `${outputLines.join("\n")}\n`, "utf8")
      }
      yield* writeLine(JSON.stringify(plan, null, 2))
      return 0
    }

    if (command === "run") {
      const shardId = argv[1]
      const outDir = parseFlag(argv.slice(2), "--out")
      const deadlineRaw = parseFlag(argv.slice(2), "--deadline-minutes")
      const publicKeyArg = parseFlag(argv.slice(2), "--public-key") ?? DEFAULT_REPORT_PUBLIC_KEY_REL
      if (!shardId || !outDir) {
        return yield* Effect.fail(
          new ScriptError({
            message: "usage: mutants.ts run <shard-id> --out <dir> [--deadline-minutes <N>] [--public-key <pem>]",
            exitCode: 2,
          }),
        )
      }
      const deadlineMinutes = deadlineRaw ? Number(deadlineRaw) : DEFAULT_DEADLINE_MINUTES
      if (!Number.isFinite(deadlineMinutes) || deadlineMinutes <= 0) {
        return yield* Effect.fail(
          new ScriptError({ message: `invalid --deadline-minutes: ${deadlineRaw}`, exitCode: 2 }),
        )
      }
      const shard = SHARD_BY_ID.get(shardId)
      if (!shard) {
        return yield* Effect.fail(
          new ScriptError({
            message: `unknown shard '${shardId}'; expected one of: ${MUTANT_SHARDS.map(s => s.id).join(", ")}`,
            exitCode: 2,
          }),
        )
      }
      const cwd = currentProcess().cwd()
      const cargoMutantsEnv = sanitizeCargoMutantsEnv(currentEnv())
      const resolvedOut = resolve(cwd, outDir)
      const resolvedPublicKeyPath = resolve(cwd, publicKeyArg)
      if (!isRegularFile(resolvedPublicKeyPath)) {
        yield* writeLine("::error::mutation report public key is missing; refusing to run without encryption")
        return 1
      }
      const publicKeyRead = yield* Effect.exit(readFileText(resolvedPublicKeyPath))
      if (publicKeyRead._tag !== "Success") {
        yield* writeLine("::error::mutation report public key could not be read; refusing to run without encryption")
        return 1
      }
      const publicKeyPem = publicKeyRead.value
      const keyCheck = yield* Effect.exit(
        Effect.tryPromise({
          try: () => parseSpkiPublicKeyPem(publicKeyPem),
          catch: () => new ScriptError({ message: "invalid report public key", exitCode: 1 }),
        }),
      )
      if (keyCheck._tag !== "Success") {
        yield* writeLine("::error::mutation report public key is invalid; refusing to run without encryption")
        return 1
      }

      const configPath = join(cwd, NEXTEST_MUTANTS_CONFIG_REL)
      yield* ensureDir(resolvedOut)

      const head = yield* runCaptureExact(["git", "rev-parse", "HEAD"], cwd, cargoMutantsEnv)
      if (head.exitCode !== 0 || head.stdout.trim() === "") {
        return yield* Effect.fail(new ScriptError({ message: "failed to resolve HEAD commit SHA", exitCode: 1 }))
      }
      const commitSha = head.stdout.trim()
      const deadlineMs = Date.now() + Math.floor(deadlineMinutes * 60_000)

      const discoveredPlans: DiscoveredSlicePlan[] = []
      const publicSlices: PublicSliceManifest[] = []
      const privateSlices: PrivateSliceDetails[] = []
      for (const sliceRef of shard.slices) {
        const target = targetById(sliceRef.targetId)
        const planOutcome = yield* Effect.exit(discoverSlicePlan(cwd, cargoMutantsEnv, sliceRef))
        const plan: DiscoveredSlicePlan =
          planOutcome._tag === "Success"
            ? planOutcome.value
            : {
                rawEntries: [],
                discoveredIds: [],
                assignedIds: [],
                publicErrorCodes: ["discovery_failed"],
                privateErrors: [`${target.id}: unexpected discovery error: ${String(planOutcome.cause)}`],
              }
        discoveredPlans.push(plan)
        const planned = makePlannedSlice(target, sliceRef, plan.discoveredIds, plan.assignedIds)
        const projected = toPublicSliceManifest(planned, target, plan.publicErrorCodes)
        publicSlices.push(projected.publicSlice)
        privateSlices.push({
          slice: planned,
          privateErrors: [...plan.privateErrors, ...projected.privateErrors],
          cargoMutantsLogExcerpt: null,
        })
      }
      const initialWrite = yield* Effect.exit(
        writeEncryptedShardOutputs(
          resolvedOut,
          shard,
          commitSha,
          false,
          false,
          publicSlices,
          privateSlices,
          publicKeyPem,
        ),
      )
      if (initialWrite._tag !== "Success") {
        yield* Effect.sync(() => {
          try {
            rmSync(join(resolvedOut, "manifest.json"), { force: true })
            rmSync(join(resolvedOut, PRIVATE_REPORT_FILENAME), { force: true })
          } catch {
            return
          }
        })
        yield* writeLine("::error::failed to encrypt initial private shard report; aborting without plaintext output")
        return 1
      }

      let anyDeadlineExceeded = false
      let abortedEarly = false
      for (const [index, sliceRef] of shard.slices.entries()) {
        const runOutcome = yield* Effect.exit(
          runSlice(cwd, cargoMutantsEnv, sliceRef, discoveredPlans[index]!, deadlineMs, configPath),
        )
        if (runOutcome._tag !== "Success") {
          const target = targetById(sliceRef.targetId)
          const failedPlan = discoveredPlans[index]!
          const failedSlice = makePlannedSlice(target, sliceRef, failedPlan.discoveredIds, failedPlan.assignedIds)
          const projected = toPublicSliceManifest(failedSlice, target, [
            ...failedPlan.publicErrorCodes,
            "runner_error",
          ])
          publicSlices[index] = projected.publicSlice
          privateSlices[index] = {
            slice: failedSlice,
            privateErrors: [
              ...failedPlan.privateErrors,
              ...projected.privateErrors,
              `unexpected runner error: ${String(runOutcome.cause)}`,
            ],
            cargoMutantsLogExcerpt: null,
          }
          abortedEarly = true
        } else {
          const completedSlice = runOutcome.value.publicSlice
          publicSlices[index] = completedSlice
          privateSlices[index] = runOutcome.value.privateDetails
          if (completedSlice.deadlineExceeded) anyDeadlineExceeded = true
          if (
            !completedSlice.workingTreeCleanAfter ||
            completedSlice.deadlineExceeded ||
            completedSlice.baseline.summary !== "Success" ||
            completedSlice.publicErrorCodes.includes("baseline_failed") ||
            completedSlice.publicErrorCodes.includes("discovery_failed") ||
            completedSlice.publicErrorCodes.includes("runner_error")
          ) {
            abortedEarly = true
          }
        }
        const writeOutcome = yield* Effect.exit(
          writeEncryptedShardOutputs(
            resolvedOut,
            shard,
            commitSha,
            !abortedEarly && index === shard.slices.length - 1,
            anyDeadlineExceeded,
            publicSlices,
            privateSlices,
            publicKeyPem,
          ),
        )
        if (writeOutcome._tag !== "Success") {
          yield* Effect.sync(() => {
            try {
              rmSync(join(resolvedOut, "manifest.json"), { force: true })
              rmSync(join(resolvedOut, PRIVATE_REPORT_FILENAME), { force: true })
            } catch {
              return
            }
          })
          yield* writeLine("::error::failed to encrypt private shard report; aborting without plaintext output")
          return 1
        }
        if (abortedEarly) {
          break
        }
      }

      let failedCount = 0
      for (const slice of publicSlices) {
        for (const code of slice.publicErrorCodes) {
          failedCount += 1
          yield* writeLine(`::error::${slice.targetId} (${slice.shardIndex}/${slice.shardCount}): ${code}`)
        }
      }
      return failedCount === 0 && !abortedEarly ? 0 : 1
    }

    if (command === "verify") {
      const shardsDir = parseFlag(argv.slice(1), "--dir")
      const outPath = parseFlag(argv.slice(1), "--out")
      const summaryPath = parseFlag(argv.slice(1), "--summary") ?? currentEnv().GITHUB_STEP_SUMMARY
      const expectedShaFlag = parseFlag(argv.slice(1), "--expected-sha")
      const publicKeyArg = parseFlag(argv.slice(1), "--public-key") ?? DEFAULT_REPORT_PUBLIC_KEY_REL
      const planResult = parseFlag(argv.slice(1), "--plan-result") ?? null
      const shardsResult = parseFlag(argv.slice(1), "--shards-result") ?? null
      const verusResult = parseFlag(argv.slice(1), "--verus-result") ?? null
      const writeBucketRaw = parseFlag(argv.slice(1), "--write-bucket")
      const epochDayRaw = parseFlag(argv.slice(1), "--epoch-day")
      const historyDir = parseFlag(argv.slice(1), "--history-dir")
      const historyStatusRaw = parseFlag(argv.slice(1), "--history-status")
      const discoverInventory = argv.includes("--discover-inventory")
      if (!shardsDir || !outPath) {
        return yield* Effect.fail(
          new ScriptError({
            message:
              "usage: mutants.ts verify --dir <shards-dir> --out <manifest.json> [--expected-sha <sha>] [--public-key <pem>] [--plan-result <status>] [--shards-result <status>] [--verus-result <status>] [--write-bucket <all|0..3>] [--epoch-day <N>] [--history-dir <dir>] [--history-status <ok|partial|unavailable>] [--discover-inventory] [--summary <md>]",
            exitCode: 2,
          }),
        )
      }
      let historyStatus: HistoryStatus = "ok"
      if (historyStatusRaw !== undefined && historyStatusRaw.trim() !== "") {
        const normalized = historyStatusRaw.trim()
        if (normalized !== "ok" && normalized !== "partial" && normalized !== "unavailable") {
          return yield* Effect.fail(
            new ScriptError({
              message: `invalid --history-status '${historyStatusRaw}'; expected ok, partial, or unavailable`,
              exitCode: 2,
            }),
          )
        }
        historyStatus = normalized
      }
      let writeBucket: number | null = null
      if (writeBucketRaw !== undefined && writeBucketRaw.trim() !== "") {
        const parsedBucket = parseWriteBucketMode(writeBucketRaw, WRITE_ROTATION_BUCKETS)
        if (!parsedBucket || parsedBucket.kind === "rotate") {
          return yield* Effect.fail(
            new ScriptError({
              message: `invalid --write-bucket '${writeBucketRaw}'; expected all or 0..${WRITE_ROTATION_BUCKETS - 1}`,
              exitCode: 2,
            }),
          )
        }
        writeBucket = parsedBucket.kind === "all" ? null : parsedBucket.bucket
      }
      let epochDay: number | null | undefined = undefined
      if (epochDayRaw !== undefined && epochDayRaw.trim() !== "") {
        if (!/^-?\d+$/.test(epochDayRaw.trim())) {
          return yield* Effect.fail(new ScriptError({ message: `invalid --epoch-day '${epochDayRaw}'`, exitCode: 2 }))
        }
        epochDay = Number.parseInt(epochDayRaw.trim(), 10)
      }
      const cwd = currentProcess().cwd()
      const cargoMutantsEnv = sanitizeCargoMutantsEnv(currentEnv())
      const resolvedPublicKeyPath = resolve(cwd, publicKeyArg)
      if (!isRegularFile(resolvedPublicKeyPath)) {
        yield* writeLine("::error::mutation report public key is missing; cannot verify encrypted shard reports")
        return 1
      }
      const publicKeyRead = yield* Effect.exit(readFileText(resolvedPublicKeyPath))
      if (publicKeyRead._tag !== "Success") {
        yield* writeLine("::error::mutation report public key could not be read; cannot verify encrypted shard reports")
        return 1
      }
      const publicKeyPem = publicKeyRead.value
      const parsedKey = yield* Effect.exit(
        Effect.tryPromise({
          try: () => parseSpkiPublicKeyPem(publicKeyPem),
          catch: () => new ScriptError({ message: "invalid report public key", exitCode: 1 }),
        }),
      )
      if (parsedKey._tag !== "Success") {
        yield* writeLine("::error::mutation report public key is invalid; cannot verify encrypted shard reports")
        return 1
      }
      const expectedKeyFingerprint = parsedKey.value.keyFingerprint
      const expectedModulusBytes = parsedKey.value.modulusBytes

      let expectedCommitSha = expectedShaFlag ?? null
      if (expectedCommitSha === null) {
        const head = yield* runCaptureExact(["git", "rev-parse", "HEAD"], cwd, cargoMutantsEnv)
        if (head.exitCode !== 0 || head.stdout.trim() === "") {
          return yield* Effect.fail(new ScriptError({ message: "failed to resolve expected HEAD commit SHA", exitCode: 1 }))
        }
        expectedCommitSha = head.stdout.trim()
      }

      let rawFileInventory: Record<string, readonly string[]> | null = null
      if (discoverInventory) {
        rawFileInventory = {}
        for (const { package: pkg, file } of uniqueMutatedFiles(MUTANT_TARGETS)) {
          const listed = yield* runCaptureExact(buildRawFileListArgs(pkg, file), cwd, cargoMutantsEnv)
          if (listed.exitCode !== 0) {
            return yield* Effect.fail(
              new ScriptError({
                message: `failed to discover canonical mutant inventory (exit ${listed.exitCode})`,
                exitCode: 1,
              }),
            )
          }
          const parsedRaw = safeParseJson<unknown>(listed.stdout)
          if (parsedRaw === null) {
            return yield* Effect.fail(
              new ScriptError({
                message: "canonical mutant inventory command returned invalid JSON",
                exitCode: 1,
              }),
            )
          }
          const parsedEntries = extractMutantEntries(parsedRaw)
          rawFileInventory[file] = parsedEntries.map(entry => entry.name!)
        }
      }

      const manifestPaths = findManifestFiles(resolve(cwd, shardsDir))
      const shardManifests: PublicShardManifest[] = []
      const privateReportErrorsByShard = new Map<string, string>()
      for (const path of manifestPaths) {
        const raw = yield* readFileText(path)
        const parsed = safeParseJson<unknown>(raw)
        if (!isPlainObject(parsed) || typeof parsed.shardId !== "string" || !Array.isArray(parsed.slices)) {
          return yield* Effect.fail(
            new ScriptError({
              message: `malformed shard manifest JSON at ${basename(dirname(path))}/manifest.json`,
              exitCode: 1,
            }),
          )
        }
        const manifest = parsed as unknown as PublicShardManifest
        shardManifests.push(manifest)
        const shardDir = dirname(path)
        const dirEntries = readdirSync(shardDir)
        const unexpectedEntries = dirEntries.filter(
          name => name !== "manifest.json" && name !== PRIVATE_REPORT_FILENAME,
        )
        if (unexpectedEntries.length > 0) {
          privateReportErrorsByShard.set(
            manifest.shardId,
            `shard artifact directory contains ${unexpectedEntries.length} unexpected file(s)`,
          )
          continue
        }
        const encPath = join(shardDir, PRIVATE_REPORT_FILENAME)
        if (!isRegularFile(encPath)) {
          privateReportErrorsByShard.set(manifest.shardId, `missing encrypted private report ${PRIVATE_REPORT_FILENAME}`)
          continue
        }
        const encRaw = yield* readFileText(encPath)
        const actualSha = sha256Hex(encRaw)
        const actualBytes = Buffer.byteLength(encRaw, "utf8")
        if (
          !manifest.privateReport ||
          actualSha !== manifest.privateReport.sha256 ||
          actualBytes !== manifest.privateReport.bytes
        ) {
          privateReportErrorsByShard.set(manifest.shardId, "encrypted private report digest or size mismatch")
          continue
        }
        const envelope = safeParseJson<unknown>(encRaw)
        if (envelope === null) {
          privateReportErrorsByShard.set(manifest.shardId, "encrypted private report is not valid JSON")
          continue
        }
        if (!isValidCommitSha(manifest.commitSha)) {
          privateReportErrorsByShard.set(manifest.shardId, "invalid commitSha")
          continue
        }
        const expectedAad = `${ENCRYPTED_REPORT_FORMAT}:${manifest.shardId}:${manifest.commitSha}`
        const envErr = validateEncryptedReportEnvelope(
          envelope,
          manifest.privateReport,
          expectedKeyFingerprint,
          expectedAad,
          expectedModulusBytes,
        )
        if (envErr) {
          privateReportErrorsByShard.set(manifest.shardId, envErr)
        }
      }
      const loadedHistory = historyDir
        ? loadPriorManifests(resolve(cwd, historyDir))
        : { manifests: [], skippedFiles: [], readError: false }
      if (loadedHistory.readError) {
        yield* writeLine("::warning title=mutation history partial::failed to read prior mutation history directory")
      }
      for (const skipped of loadedHistory.skippedFiles) {
        yield* writeLine(`::warning title=malformed prior mutation manifest::skipped ${skipped}`)
      }
      if ((loadedHistory.readError || loadedHistory.skippedFiles.length > 0) && historyStatus === "ok") {
        historyStatus = "partial"
      }
      const merged = verifyRunManifests(shardManifests, {
        expectedCommitSha,
        expectedKeyFingerprint,
        privateReportErrorsByShard,
        planResult,
        shardsResult,
        verusResult,
        writeBucket,
        ...(epochDay !== undefined ? { epochDay } : {}),
        historyStatus,
        priorManifests: loadedHistory.manifests,
        rawFileInventory,
      })
      const resolvedOut = resolve(cwd, outPath)
      yield* ensureDir(dirname(resolvedOut))
      yield* writeFileText(resolvedOut, `${JSON.stringify(merged, null, 2)}\n`)

      const markdown = renderCoverageMarkdown(merged)
      yield* writeLine(markdown)
      if (summaryPath) {
        appendFileSync(summaryPath, `${markdown}\n`, "utf8")
      }
      for (const err of merged.errors) {
        yield* writeLine(`::error::${err}`)
      }
      return merged.ok ? 0 : 1
    }

    if (command === "decrypt") {
      if (currentEnv().GITHUB_ACTIONS === "true") {
        yield* writeLine("::error::refusing to decrypt private mutation report inside GitHub Actions")
        return 1
      }
      const inPath = parseFlag(argv.slice(1), "--in")
      const keyPath = parseFlag(argv.slice(1), "--key")
      if (!inPath || !keyPath) {
        return yield* Effect.fail(
          new ScriptError({
            message: "usage: mutants.ts decrypt --in <private-report.enc.json> --key <private.pem>",
            exitCode: 2,
          }),
        )
      }
      const cwd = currentProcess().cwd()
      const encRaw = yield* readFileText(resolve(cwd, inPath))
      const keyPem = yield* readFileText(resolve(cwd, keyPath))
      const parsedEnvelope = safeParseJson<EncryptedReportEnvelope>(encRaw)
      if (!parsedEnvelope || !isPlainObject(parsedEnvelope)) {
        return yield* Effect.fail(new ScriptError({ message: "failed to parse encrypted report JSON", exitCode: 1 }))
      }
      const decrypted = yield* Effect.tryPromise({
        try: async () => decryptPrivateReport(parsedEnvelope, keyPem),
        catch: () => new ScriptError({ message: "failed to decrypt private report", exitCode: 1 }),
      })
      if (
        !isPlainObject(decrypted) ||
        typeof decrypted.shardId !== "string" ||
        decrypted.shardId.length === 0 ||
        typeof decrypted.commitSha !== "string" ||
        decrypted.commitSha.length === 0
      ) {
        return yield* Effect.fail(
          new ScriptError({ message: "decrypted private report is missing required shardId/commitSha identity", exitCode: 1 }),
        )
      }
      const expectedAad = `${ENCRYPTED_REPORT_FORMAT}:${decrypted.shardId}:${decrypted.commitSha}`
      if (parsedEnvelope.aad !== expectedAad) {
        return yield* Effect.fail(
          new ScriptError({ message: "decrypted payload shardId/commitSha does not match envelope aad", exitCode: 1 }),
        )
      }
      yield* writeLine(JSON.stringify(decrypted, null, 2))
      return 0
    }

    return yield* Effect.fail(
      new ScriptError({
        message: "usage: mutants.ts <plan|plan-matrix|run|verify|decrypt> ...",
        exitCode: 2,
      }),
    )
  })
}

if (import.meta.main) {
  const exit = await Effect.runPromise(Effect.exit(runMutantsCli(currentProcess().argv.slice(2))))
  if (exit._tag === "Success") {
    process.exit(exit.value)
  }
  console.error("::error::mutation runner terminated unexpectedly")
  process.exit(1)
}
