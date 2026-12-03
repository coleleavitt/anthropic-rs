// Build the native addon with plain cargo and expose it next to index.js as
// `anthropic-napi.<platform>-<arch>.node`, the name the loader looks for.
//
//   node scripts/build.mjs            # release; the .node links to target/release
//   node scripts/build.mjs --debug    # debug; the .node links to target/debug
//   node scripts/build.mjs --copy     # release, copied (npm pack skips symlinks; prepack runs it)
//
// With the link in place a later `cargo build --release` at the workspace root
// reaches every consumer, no copy step. The .node is swapped in by rename, so
// a running process keeps the addon it loaded. Honours CARGO_TARGET_DIR. Uses
// whatever toolchain `cargo` resolves to.
import { execFileSync } from 'node:child_process'
import { copyFileSync, existsSync, renameSync, rmSync, symlinkSync } from 'node:fs'
import { dirname, join, relative, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const here = dirname(fileURLToPath(import.meta.url))
const pkg = resolve(here, '..')
const workspace = resolve(pkg, '..')
const debug = process.argv.includes('--debug')
const copy = process.argv.includes('--copy') || process.platform === 'win32'
const profile = debug ? 'debug' : 'release'

execFileSync(
  'cargo',
  ['build', '-p', 'anthropic-napi', ...(debug ? [] : ['--release'])],
  { cwd: workspace, stdio: 'inherit' },
)

const targetDir = process.env.CARGO_TARGET_DIR
  ? resolve(process.env.CARGO_TARGET_DIR)
  : join(workspace, 'target')
const artifact = {
  linux: 'libanthropic_napi.so',
  darwin: 'libanthropic_napi.dylib',
  win32: 'anthropic_napi.dll',
}[process.platform]
if (!artifact) throw new Error(`unsupported platform ${process.platform}`)
const from = join(targetDir, profile, artifact)
if (!existsSync(from)) throw new Error(`build output not found: ${from}`)
const to = join(pkg, `anthropic-napi.${process.platform}-${process.arch}.node`)
const staged = `${to}.${process.pid}`
rmSync(staged, { force: true })
if (copy) copyFileSync(from, staged)
else symlinkSync(relative(pkg, from), staged)
renameSync(staged, to)
console.log(`anthropic-napi: ${to} ${copy ? 'copied from' : '->'} ${from}`)
