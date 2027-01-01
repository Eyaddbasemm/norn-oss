import { describe, expect, test } from "bun:test"
import { mkdtempSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join, resolve } from "node:path"
import { formatNorn } from "../src/fmt.ts"
import { parseNorn } from "../src/parser.ts"
import { checkNorn, compileNorn } from "../src/runner.ts"
import { MAX_SOURCE_BYTES, NornLangError } from "../src/span.ts"

const CLI = resolve(import.meta.dir, "../src/cli.ts")

const HEADER = "domain vault version 1.0.0\n  access desk\n"

function objectSource(mods: string, body = "  n as 0 to 1"): string {
  const suffix = mods.length > 0 ? ` ${mods}` : ""
  return `${HEADER}\nobject Seal${suffix}\n${body}\n`
}

function diagnosticCodes(err: unknown): readonly string[] {
  expect(err).toBeInstanceOf(NornLangError)
  return (err as NornLangError).diagnostics.map((d) => d.code)
}

function expectParseErrorCode(source: string, expectedCode: string): void {
  try {
    parseNorn(source, "hardening.norn")
    throw new Error(`expected parse error ${expectedCode}`)
  } catch (err) {
    expect(diagnosticCodes(err)).toContain(expectedCode)
  }
}

function expectFormatErrorCode(source: string, expectedCode: string): void {
  try {
    formatNorn(source, "hardening.norn")
    throw new Error(`expected format error ${expectedCode}`)
  } catch (err) {
    expect(diagnosticCodes(err)).toContain(expectedCode)
  }
}

function runCli(args: readonly string[]): { readonly exitCode: number; readonly stdout: string; readonly stderr: string } {
  const proc = Bun.spawnSync(["bun", CLI, ...args], { stdout: "pipe", stderr: "pipe" })
  return {
    exitCode: proc.exitCode ?? 1,
    stdout: Buffer.from(proc.stdout).toString("utf8"),
    stderr: Buffer.from(proc.stderr).toString("utf8"),
  }
}

describe("norn-lang consumption modifiers, decimal range scale, and CLI file bounds", () => {
  test("single consumption modifiers affine, linear, and one_time still parse", () => {
    const unrestricted = parseNorn(objectSource(""), "hardening.norn")
    const affine = parseNorn(objectSource("affine"), "hardening.norn")
    const linear = parseNorn(objectSource("linear"), "hardening.norn")
    const oneTime = parseNorn(objectSource("one_time"), "hardening.norn")
    const unrestrictedObj = unrestricted.declarations.find((d) => d.kind === "object")
    const affineObj = affine.declarations.find((d) => d.kind === "object")
    const linearObj = linear.declarations.find((d) => d.kind === "object")
    const oneTimeObj = oneTime.declarations.find((d) => d.kind === "object")
    expect(unrestrictedObj?.kind === "object" ? unrestrictedObj.consumption : undefined).toBe("unrestricted")
    expect(affineObj?.kind === "object" ? affineObj.consumption : undefined).toBe("affine")
    expect(linearObj?.kind === "object" ? linearObj.consumption : undefined).toBe("linear")
    expect(oneTimeObj?.kind === "object" ? oneTimeObj.consumption : undefined).toBe("affine")
    expect(formatNorn(objectSource("affine"), "hardening.norn")).toContain("object Seal affine")
    expect(formatNorn(objectSource("linear"), "hardening.norn")).toContain("object Seal linear")
    expect(formatNorn(objectSource("one_time"), "hardening.norn")).toContain("object Seal affine")
  })

  test("duplicate or conflicting consumption modifiers fail parse, format, compile, and check", async () => {
    const conflicts = [
      "linear affine",
      "linear one_time",
      "affine linear",
      "one_time linear",
      "linear linear",
      "affine affine",
      "one_time one_time",
      "affine one_time",
      "one_time affine",
    ] as const
    for (const mods of conflicts) {
      const source = objectSource(mods)
      expectParseErrorCode(source, "NORN-LANG-DUPLICATE-CONSUMPTION")
      expectFormatErrorCode(source, "NORN-LANG-DUPLICATE-CONSUMPTION")
      try {
        await compileNorn(source, { file: "hardening.norn" })
        throw new Error(`expected compileNorn to refuse ${mods}`)
      } catch (err) {
        expect(diagnosticCodes(err)).toContain("NORN-LANG-DUPLICATE-CONSUMPTION")
      }
      try {
        await checkNorn(source, { file: "hardening.norn" })
        throw new Error(`expected checkNorn to refuse ${mods}`)
      } catch (err) {
        expect(diagnosticCodes(err)).toContain("NORN-LANG-DUPLICATE-CONSUMPTION")
      }
    }
  })

  test("decimal ranges accept scale 18 and refuse scale 19 on either bound", () => {
    const scale18 = `0.${"0".repeat(17)}1`
    const hi18 = `1.${"0".repeat(18)}`
    const scale19 = `0.${"0".repeat(18)}1`
    const hi19 = `1.${"0".repeat(18)}1`
    const ok = parseNorn(objectSource("", `  amt as ${scale18} to ${hi18}`), "hardening.norn")
    const okObj = ok.declarations.find((d) => d.kind === "object")
    const okTy = okObj?.kind === "object" ? okObj.properties[0]?.ty : undefined
    expect(okTy?.kind === "decimal" ? okTy.scale : undefined).toBe(18)
    expect(formatNorn(objectSource("", `  amt as ${scale18} to ${hi18}`), "hardening.norn")).toContain(scale18)
    expectParseErrorCode(objectSource("", `  amt as ${scale19} to 1.0`), "NORN-LANG-DECIMAL-SCALE")
    expectParseErrorCode(objectSource("", `  amt as 0.0 to ${hi19}`), "NORN-LANG-DECIMAL-SCALE")
    expectParseErrorCode(objectSource("", `  amt as -${scale19} to 1.0`), "NORN-LANG-DECIMAL-SCALE")
    expectParseErrorCode(objectSource("", `  amt as -1.0 to -${scale19}`), "NORN-LANG-DECIMAL-SCALE")
    expectFormatErrorCode(objectSource("", `  amt as ${scale19} to 1.0`), "NORN-LANG-DECIMAL-SCALE")
    expectParseErrorCode(objectSource("", "  amt as Decimal(19)"), "NORN-LANG-DECIMAL-SCALE")
  })

  test("CLI refuses oversized and non-regular inputs before unbounded reads", () => {
    const dir = mkdtempSync(join(tmpdir(), "norn-lang-hardening-"))
    try {
      const oversizeNorn = join(dir, "oversize.norn")
      const oversizeTs = join(dir, "oversize.ts")
      const oversizeIr = join(dir, "oversize.json")
      const oversizeScenario = join(dir, "oversize.scenario.json")
      const validNorn = join(dir, "ok.norn")
      writeFileSync(oversizeNorn, "x".repeat(MAX_SOURCE_BYTES + 1), "utf8")
      writeFileSync(oversizeTs, "x".repeat(MAX_SOURCE_BYTES + 1), "utf8")
      writeFileSync(oversizeIr, "x".repeat(16 * 1024 * 1024 + 1), "utf8")
      writeFileSync(oversizeScenario, "x".repeat(4 * 1024 * 1024 + 1), "utf8")
      writeFileSync(validNorn, objectSource("linear"), "utf8")

      for (const cmd of ["fmt", "hash", "compile", "check"] as const) {
        const result = runCli([cmd, oversizeNorn])
        expect(result.exitCode).not.toBe(0)
        expect(result.stderr).toContain("exceeds")
        expect(result.stderr).toContain(String(MAX_SOURCE_BYTES))
        expect(result.stderr).not.toContain("NORN-LANG-LIMIT-SIZE")
      }

      const hashTs = runCli(["hash", oversizeTs])
      expect(hashTs.exitCode).not.toBe(0)
      expect(hashTs.stderr).toContain("exceeds")
      expect(hashTs.stderr).toContain(String(MAX_SOURCE_BYTES))

      const printIr = runCli(["print", oversizeIr, "--no-verify"])
      expect(printIr.exitCode).not.toBe(0)
      expect(printIr.stderr).toContain("exceeds")

      const testScenario = runCli(["test", validNorn, oversizeScenario])
      expect(testScenario.exitCode).not.toBe(0)
      expect(testScenario.stderr).toContain("exceeds")

      const directory = runCli(["fmt", dir])
      expect(directory.exitCode).not.toBe(0)
      expect(directory.stderr.toLowerCase()).toContain("regular file")
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })
})
