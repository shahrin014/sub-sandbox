// Compute the next release version for sub-sandbox and write it to
// package.json, or skip when nothing user-facing changed.
//
// Bump rules (conventional commits, applied to subjects since the last release tag):
//   major:  a "BREAKING CHANGE" line or "!:"
//   minor:  feat(scope)?:
//   patch:  fix:, perf:, refactor:
//   skip:   nothing above (e.g. docs:, ci:, chore:)
//
// Env:
//   INPUT_LEVEL   auto (default) | patch | minor | major
//   INPUT_FORCE   "true" makes INPUT_LEVEL override detection when INPUT_LEVEL != auto
//   GITHUB_OUTPUT populated -> writes new_version= / skip=true; else prints to stdout.
import { execFileSync } from "node:child_process"
import { appendFileSync, readFileSync, writeFileSync } from "node:fs"

const root = process.cwd()
const manifest = "package.json"
function git(args) {
  return execFileSync("git", args, { cwd: root, encoding: "utf8" }).trim()
}

function lastTag() {
  try {
    return git(["describe", "--tags", "--abbrev=0"])
  } catch {
    return null
  }
}

function prevVersion() {
  const tag = lastTag()
  if (tag) return tag.replace(/^v/, "")
  const pkg = JSON.parse(readFileSync(manifest, "utf8"))
  return pkg.version ?? "0.0.0"
}

function subjectsSinceLastTag() {
  const tag = lastTag()
  if (tag) {
    return git(["log", "--format=%s", `${tag}..HEAD`]).split(/\n/).filter(Boolean)
  }
  return (git(["log", "--format=%s"]) || "").split(/\n/).filter(Boolean)
}

function detectLevel(subjects) {
  const joined = subjects.join("\n")
  if (/breaking change/i.test(joined) || subjects.some((s) => /!:\s/.test(s))) return "major"
  if (subjects.some((s) => /^feat(\([^)]*\))?:/.test(s))) return "minor"
  if (subjects.some((s) => /^(fix|perf|refactor)(\([^)]*\))?:/.test(s))) return "patch"
  return "skip"
}

function bump(version, level) {
  const [a, b, c] = /^(\d+)\.(\d+)\.(\d+)/.exec(version).slice(1).map(Number)
  if (level === "major") return `${a + 1}.0.0`
  if (level === "minor") return `${a}.${b + 1}.0`
  return `${a}.${b}.${c + 1}`
}

function emit(key, value) {
  if (process.env.GITHUB_OUTPUT) appendFileSync(process.env.GITHUB_OUTPUT, `${key}=${value}\n`)
  else console.log(`${key}=${value}`)
}

const requested = process.env.INPUT_LEVEL || "auto"
const level = requested !== "auto"
  ? (process.env.INPUT_FORCE === "true" ? requested : detectLevel(subjectsSinceLastTag()) === "skip" ? "skip" : requested)
  : detectLevel(subjectsSinceLastTag())

if (level === "skip") {
  emit("skip", "true")
  process.exit(0)
}

const next = bump(prevVersion(), level)
const pkg = JSON.parse(readFileSync(manifest, "utf8"))
pkg.version = next
writeFileSync(manifest, JSON.stringify(pkg, null, 2) + "\n")
emit("new_version", next)
