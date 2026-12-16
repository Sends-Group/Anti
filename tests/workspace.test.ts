import { existsSync, readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, expect, it } from 'vitest'
import { repoRoot } from '@antibody/testkit'

const root = repoRoot()
const packagesDir = join(root, 'packages')

const REQUIRED_PACKAGES = [
  'core',
  'store',
  'policy',
  'source',
  'cases',
  'llm',
  'tools',
  'triage',
  'memory',
  'response',
  'control',
  'cli',
  'testkit',
]

const PINNED_CORDIS_VERSION = '4.0.0-rc.15'

interface PackageManifest {
  name: string
  private?: boolean
  type?: string
  main?: string
  types?: string
  dependencies?: Record<string, string>
  devDependencies?: Record<string, string>
}

describe('pnpm monorepo skeleton', () => {
  it('contains every required package with manifest, tsconfig and entry source', () => {
    const dirs = readdirSync(packagesDir, { withFileTypes: true })
      .filter((entry) => entry.isDirectory())
      .map((entry) => entry.name)
      .sort()
    expect(dirs).toEqual([...REQUIRED_PACKAGES].sort())
    for (const dir of REQUIRED_PACKAGES) {
      const base = join(packagesDir, dir)
      expect(existsSync(join(base, 'package.json')), `${dir}/package.json`).toBe(true)
      expect(existsSync(join(base, 'tsconfig.json')), `${dir}/tsconfig.json`).toBe(true)
      expect(existsSync(join(base, 'src', 'index.ts')), `${dir}/src/index.ts`).toBe(true)
      const manifest = JSON.parse(readFileSync(join(base, 'package.json'), 'utf8')) as PackageManifest
      expect(manifest.name).toBe(`@antibody/${dir}`)
      expect(manifest.private).toBe(true)
      expect(manifest.type).toBe('module')
      expect(manifest.main).toBe('./dist/index.js')
      expect(manifest.types).toBe('./dist/index.d.ts')
    }
  })

  it('pins cordis to an exact version everywhere and in the installed tree', () => {
    for (const dir of REQUIRED_PACKAGES) {
      const manifest = JSON.parse(readFileSync(join(packagesDir, dir, 'package.json'), 'utf8')) as PackageManifest
      const version = manifest.dependencies?.cordis
      if (version !== undefined) {
        expect(version, `${dir} cordis version must be exact (no ^/~ range)`).toBe(PINNED_CORDIS_VERSION)
      }
    }
    const installed = JSON.parse(
      readFileSync(join(packagesDir, 'core', 'node_modules', 'cordis', 'package.json'), 'utf8'),
    ) as { version: string }
    expect(installed.version).toBe(PINNED_CORDIS_VERSION)
    const lock = readFileSync(join(root, 'pnpm-lock.yaml'), 'utf8')
    expect(lock).toContain(`cordis@${PINNED_CORDIS_VERSION}`)
  })

  it('ships the offline CI workflow, schemas directory and generic prompt baseline', () => {
    const workflow = readFileSync(join(root, '.github', 'workflows', 'ci.yml'), 'utf8')
    expect(workflow).toContain('pnpm install --frozen-lockfile')
    expect(workflow).toContain('pnpm build')
    expect(workflow).toContain('pnpm test')
    expect(workflow).not.toMatch(/OPENAI_API_KEY|LLM_API_KEY|secrets\./)
    expect(workflow).toContain('no external network')

    expect(existsSync(join(root, 'schemas', 'CHANGELOG.md'))).toBe(true)
    expect(existsSync(join(root, 'prompts', 'triage-v1.md'))).toBe(true)
    expect(existsSync(join(root, 'profiles', 'README.md'))).toBe(true)
    expect(existsSync(join(root, 'fixtures', 'traces', 'clean.trace.ndjson'))).toBe(true)
    expect(existsSync(join(root, 'fixtures', 'traces', 'attack.trace.ndjson'))).toBe(true)
  })

  it('keeps runtime code free of external network clients and API key literals', () => {
    // Offline-capable runtime: the single model endpoint seam
    // (`packages/llm/src/openai.ts`, N4) is the only runtime source file allowed
    // to call `fetch`. Every other source file must stay network-free, and no
    // source file may import node:http/https/net or embed an API key literal.
    const networkSeam = join(packagesDir, 'llm', 'src', 'openai.ts')
    // Local Unix-domain-socket IPC for the control plane (N9) is the only allowed
    // `node:net` import; HTTP(S) clients remain forbidden everywhere.
    const udsSeam = join(packagesDir, 'control', 'src', 'uds.ts')
    const walk = (dir: string): string[] => {
      const out: string[] = []
      for (const entry of readdirSync(dir, { withFileTypes: true })) {
        const full = join(dir, entry.name)
        if (entry.isDirectory()) {
          if (entry.name === 'test' || entry.name === 'dist' || entry.name === 'node_modules') continue
          out.push(...walk(full))
        } else if (entry.name.endsWith('.ts')) {
          out.push(full)
        }
      }
      return out
    }
    const fetchCallers: string[] = []
    for (const dir of REQUIRED_PACKAGES) {
      for (const file of walk(join(packagesDir, dir, 'src'))) {
        const source = readFileSync(file, 'utf8')
        if (/\bfetch\s*\(/.test(source)) fetchCallers.push(file)
        if (file !== networkSeam) {
          expect(source, `${file} must not call fetch`).not.toMatch(/\bfetch\s*\(/)
        }
        expect(source, `${file} must not import node:http/https`).not.toMatch(
          /from\s+['"](?:node:)?(?:http|https)['"]/,
        )
        if (file !== udsSeam) {
          expect(source, `${file} must not import node:net`).not.toMatch(
            /from\s+['"](?:node:)?net['"]/,
          )
        }
        expect(source, `${file} must not contain an API key literal`).not.toMatch(/sk-[A-Za-z0-9]{16,}/)
      }
    }
    expect(fetchCallers).toEqual([networkSeam])
  })
})
