import {
  type AppError,
  Effect,
  Schema,
  ScriptError,
  currentProcess,
  runCapture,
  runMain,
  writeErrLine,
  writeLine,
} from "./lib/runtime.ts"
import { checkBaseline, tally } from "./lib/shrinking.ts"

const LIST = "scripts/ci/effect-boundaries.json"
const TARGETS = [
  "packages/norn-reconcile/src",
  "packages/norn-sdk/src",
  "scripts/ci",
  "tools/norn-ts/src",
  "tools/norn-ts/test-policy.ts",
]
const Report = Schema.fromJsonString(Schema.Struct({
  diagnostics: Schema.Array(Schema.Struct({ message: Schema.String, filename: Schema.String })),
  number_of_files: Schema.Int.check(Schema.isGreaterThan(0)),
}))

function runEffectBoundaries(): Effect.Effect<number, AppError> {
  return Effect.gen(function* () {
    const root = currentProcess().cwd()
    const lint = yield* runCapture(
      ["tools/lint/node_modules/.bin/oxlint", "--config", "tools/lint/effect.js", "--disable-nested-config", "--no-ignore", "-f", "json", ...TARGETS],
      { cwd: root },
    )
    const report = yield* Effect.mapError(
      Schema.decodeUnknownEffect(Report)(lint.stdout),
      cause => new ScriptError({ message: `oxlint exited ${lint.exitCode}: ${lint.stderr}${String(cause)}` }),
    )
    const found = tally(report.diagnostics.map(({ filename, message }) => [filename, message.replace(` (${filename})`, "")] as const))
    if (currentProcess().argv.includes("--print")) {
      yield* writeLine(JSON.stringify(found, null, 2))
      return 0
    }
    const problems = yield* checkBaseline(root, LIST, found)
    for (const problem of problems) yield* writeErrLine(`effect boundaries: ${problem}`)
    if (problems.length > 0) return 1
    yield* writeLine(`effect boundaries: ${report.number_of_files} files, ${report.diagnostics.length} listed findings left, none added`)
    return 0
  })
}

if (import.meta.main) {
  await Effect.runPromise(runMain(runEffectBoundaries()))
}
