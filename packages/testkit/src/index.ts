import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { Context, type Fiber } from 'cordis'

export {
  ScriptedAdapter,
  createScriptedAdapter,
  type ScriptedAdapterOptions,
  type ScriptedStep,
} from './scripted.js'

/**
 * Minimal Cordis test harness: each test gets its own root Context and tracks
 * every fiber it starts so teardown disposes in reverse registration order.
 * Later issues extend this package with testkit fake sources.
 */
export class TestContext {
  readonly ctx: Context = new Context()
  private readonly fibers: Fiber[] = []

  use(component: any, config?: any): Fiber {
    const fiber = this.ctx.use(component, config)
    this.fibers.push(fiber)
    return fiber
  }

  get fiberCount(): number {
    return this.fibers.length
  }

  async dispose(): Promise<void> {
    const pending = this.fibers.splice(0).reverse()
    for (const fiber of pending) {
      await fiber.dispose()
    }
  }
}

export function createTestContext(): TestContext {
  return new TestContext()
}

/** Run a callback against a fresh TestContext and always tear it down. */
export async function withTestContext<T>(callback: (test: TestContext) => Promise<T> | T): Promise<T> {
  const test = createTestContext()
  try {
    return await callback(test)
  } finally {
    await test.dispose()
  }
}

export interface TempDataDir {
  path: string
  cleanup(): void
}

/** Isolated temp data directory for tests (never the shared default data dir). */
export function createTempDataDir(prefix = 'antibody-test-'): TempDataDir {
  const path = mkdtempSync(join(tmpdir(), prefix))
  let cleaned = false
  return {
    path,
    cleanup() {
      if (cleaned) return
      cleaned = true
      rmSync(path, { recursive: true, force: true })
    },
  }
}


/** Repository root (test-only helper; resolves from packages/testkit/src or dist). */
export function repoRoot(): string {
  return fileURLToPath(new URL('../../..', import.meta.url))
}

export function fixturePath(...parts: string[]): string {
  return join(repoRoot(), 'fixtures', ...parts)
}

export function readFixtureJson<T = unknown>(...parts: string[]): T {
  return JSON.parse(readFileSync(fixturePath(...parts), 'utf8')) as T
}

export function readFixtureText(...parts: string[]): string {
  return readFileSync(fixturePath(...parts), 'utf8')
}

export function readFixtureNdjson<T = unknown>(...parts: string[]): T[] {
  return readFixtureText(...parts)
    .split('\n')
    .map((line) => line.trim())
    .filter((line) => line.length > 0)
    .map((line) => JSON.parse(line) as T)
}
