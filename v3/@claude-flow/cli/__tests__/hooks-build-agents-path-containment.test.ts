/**
 * Path containment for hooks_build-agents.
 *
 * The MCP handler writes agent configs with persist on by default. The
 * caller-supplied format is appended to each filename and joined onto
 * outputDir. These tests call the real handler (the same function the
 * stdio MCP server passes tools/call arguments to) and require that a
 * format or symlink which climbs out of the chosen output directory
 * neither creates nor modifies anything outside that directory.
 *
 * They fail while that write can escape, and pass once it cannot.
 */
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, realpathSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, relative, resolve, sep } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { hooksBuildAgents } from '../src/mcp-tools/hooks-tools.js';

const ORIGINAL = 'original-outside-content\n';

function traversalFormat(outputDir: string, root: string, leaf: string): string {
  const depth = relative(root, outputDir).split(sep).filter(Boolean).length;
  // `${agent}.${format}` adds one segment before the caller-supplied format,
  // so one extra parent segment is required to leave outputDir.
  return `yaml/${'../'.repeat(depth + 1)}${leaf}`;
}

function listFiles(dir: string): string[] {
  if (!existsSync(dir)) return [];
  const files: string[] = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const path = join(dir, entry.name);
    if (entry.isSymbolicLink()) continue;
    if (entry.isDirectory()) files.push(...listFiles(path));
    else if (entry.isFile()) files.push(path);
  }
  return files;
}

function outsideSnapshot(root: string, outputDir: string): Map<string, string> {
  const base = resolve(outputDir);
  const snapshot = new Map<string, string>();
  for (const file of listFiles(root)) {
    const abs = resolve(file);
    if (abs === base || abs.startsWith(base + sep)) continue;
    snapshot.set(abs, readFileSync(file, 'utf8'));
  }
  return snapshot;
}

function expectOutsideUnchanged(before: Map<string, string>, after: Map<string, string>): void {
  expect([...after.keys()].sort()).toEqual([...before.keys()].sort());
  for (const [file, content] of before) {
    expect(after.get(file)).toBe(content);
  }
}

function isInside(parent: string, child: string): boolean {
  const base = resolve(parent);
  const target = resolve(child);
  return target === base || target.startsWith(base + sep);
}

async function buildAgents(params: Record<string, unknown>): Promise<{ failed: boolean; result: unknown }> {
  try {
    const result = await hooksBuildAgents.handler(params);
    return { failed: false, result };
  } catch {
    return { failed: true, result: undefined };
  }
}

function expectReportedPathsStayInside(outputDir: string, result: unknown): void {
  if (!result || typeof result !== 'object' || !('agents' in result)) return;
  const agents = (result as { agents?: Array<{ configFile?: string }> }).agents;
  if (!Array.isArray(agents)) return;
  const base = existsSync(outputDir) ? realpathSync(outputDir) : resolve(outputDir);
  for (const agent of agents) {
    if (typeof agent.configFile !== 'string') continue;
    const lexical = resolve(agent.configFile);
    const located = existsSync(agent.configFile) ? realpathSync(agent.configFile) : lexical;
    expect(isInside(base, lexical)).toBe(true);
    expect(isInside(base, located)).toBe(true);
  }
}

describe('hooks_build-agents stays inside the chosen output directory', () => {
  let root: string | undefined;

  afterEach(() => {
    if (root) rmSync(root, { recursive: true, force: true });
    root = undefined;
  });

  it('does not overwrite a file outside outputDir when format contains parent segments', async () => {
    root = mkdtempSync(join(tmpdir(), 'build-agents-escape-'));
    const outputDir = join(root, 'workspace', 'chosen');
    const victim = join(root, 'outside', 'secret');
    mkdirSync(outputDir, { recursive: true });
    mkdirSync(join(root, 'outside'), { recursive: true });
    writeFileSync(victim, ORIGINAL);

    const before = outsideSnapshot(root, outputDir);
    const { result } = await buildAgents({
      outputDir,
      format: traversalFormat(outputDir, root, 'outside/secret'),
    });

    expectOutsideUnchanged(before, outsideSnapshot(root, outputDir));
    expect(readFileSync(victim, 'utf8')).toBe(ORIGINAL);
    expectReportedPathsStayInside(outputDir, result);
  });

  it('does not escape when parent segments are nested under an extra directory', async () => {
    root = mkdtempSync(join(tmpdir(), 'build-agents-nested-'));
    const outputDir = join(root, 'workspace', 'chosen');
    const victim = join(root, 'outside', 'secret');
    mkdirSync(outputDir, { recursive: true });
    mkdirSync(join(root, 'outside'), { recursive: true });
    writeFileSync(victim, ORIGINAL);

    const depth = relative(root, outputDir).split(sep).filter(Boolean).length;
    const format = `json/subdir/${'../'.repeat(depth + 2)}outside/secret`;
    const before = outsideSnapshot(root, outputDir);
    const { result } = await buildAgents({ outputDir, format, focus: 'security' });

    expectOutsideUnchanged(before, outsideSnapshot(root, outputDir));
    expect(readFileSync(victim, 'utf8')).toBe(ORIGINAL);
    expectReportedPathsStayInside(outputDir, result);
  });

  it('does not follow a symlink inside outputDir to write outside it', async () => {
    root = mkdtempSync(join(tmpdir(), 'build-agents-symlink-'));
    const outputDir = join(root, 'workspace', 'chosen');
    const outsideDir = join(root, 'outside');
    const victim = join(outsideDir, 'kept');
    mkdirSync(outputDir, { recursive: true });
    mkdirSync(outsideDir, { recursive: true });
    writeFileSync(victim, ORIGINAL);
    symlinkSync(outsideDir, join(outputDir, 'coder.yaml'));

    const before = outsideSnapshot(root, outputDir);
    const { result } = await buildAgents({ outputDir, format: 'yaml/kept' });

    expectOutsideUnchanged(before, outsideSnapshot(root, outputDir));
    expect(readFileSync(victim, 'utf8')).toBe(ORIGINAL);
    expectReportedPathsStayInside(outputDir, result);
  });

  it('writes yaml and json configs inside outputDir and leaves the outside file untouched', async () => {
    root = mkdtempSync(join(tmpdir(), 'build-agents-safe-'));
    const outputDir = join(root, 'workspace', 'chosen');
    const victim = join(root, 'outside', 'secret');
    mkdirSync(outputDir, { recursive: true });
    mkdirSync(join(root, 'outside'), { recursive: true });
    writeFileSync(victim, ORIGINAL);

    for (const format of ['yaml', 'json']) {
      const before = outsideSnapshot(root, outputDir);
      const { failed, result } = await buildAgents({ outputDir, format, persist: true });
      expect(failed).toBe(false);
      expectOutsideUnchanged(before, outsideSnapshot(root, outputDir));
      expect(readFileSync(victim, 'utf8')).toBe(ORIGINAL);
      expectReportedPathsStayInside(outputDir, result);

      const written = listFiles(outputDir).filter((file) => file.endsWith(`.${format}`));
      expect(written.length).toBeGreaterThan(0);
      for (const file of written) {
        expect(isInside(realpathSync(outputDir), realpathSync(file))).toBe(true);
        expect(readFileSync(file, 'utf8').length).toBeGreaterThan(0);
      }
    }
  });

  it('does not create or modify files when persist is disabled', async () => {
    root = mkdtempSync(join(tmpdir(), 'build-agents-nopersist-'));
    const outputDir = join(root, 'workspace', 'chosen');
    const victim = join(root, 'outside', 'secret');
    mkdirSync(outputDir, { recursive: true });
    mkdirSync(join(root, 'outside'), { recursive: true });
    writeFileSync(victim, ORIGINAL);
    const insideBefore = listFiles(outputDir);

    const before = outsideSnapshot(root, outputDir);
    await buildAgents({
      outputDir,
      format: traversalFormat(outputDir, root, 'outside/secret'),
      persist: false,
    });

    expectOutsideUnchanged(before, outsideSnapshot(root, outputDir));
    expect(readFileSync(victim, 'utf8')).toBe(ORIGINAL);
    expect(listFiles(outputDir)).toEqual(insideBefore);
  });
});
