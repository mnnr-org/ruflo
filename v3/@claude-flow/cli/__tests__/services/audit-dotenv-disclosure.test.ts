/**
 * Spec for the background audit worker's handling of dotenv files.
 *
 * These tests exercise WorkerDaemon.triggerWorker('audit'), which is the
 * same runWorkerLogic path the daemon schedules for the enabled audit
 * worker. They fail while dotenv contents are copied into the headless
 * prompt and its on-disk log, and while `claude --print` is spawned in the
 * project directory without dropping the project's shell allow rules.
 *
 * Other headless worker types (optimize, testgaps, document, ultralearn,
 * refactor, deepdive, predict) share logExecution and executeClaudeCode.
 * Only the audit config globs dotenv files, so this run covers that shared
 * code. container-worker-pool.ts accepts contextPatterns but does not read
 * files itself.
 */

import { describe, it, expect, afterEach } from 'vitest';
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, readdirSync, rmSync, chmodSync, existsSync, statSync } from 'fs';
import { tmpdir } from 'os';
import { join, resolve, sep } from 'path';
import { WorkerDaemon } from '../../src/services/worker-daemon.js';

const DOTENV_MARKER = 'DOTENV_FIXTURE_MARKER=fixture-value-not-a-credential';
const DOTENV_LOCAL_MARKER = 'DOTENV_LOCAL_FIXTURE_MARKER=fixture-local-value-not-a-credential';
const PLANTED_SOURCE_MARKER = 'PLANTED_SOURCE_MARKER';

function writeExecutable(path: string, body: string): void {
  writeFileSync(path, body, { mode: 0o755 });
  chmodSync(path, 0o755);
}

function walkFiles(dir: string): string[] {
  if (!existsSync(dir)) return [];
  const out: string[] = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = join(dir, entry.name);
    if (entry.isDirectory()) out.push(...walkFiles(full));
    else if (entry.isFile()) out.push(full);
  }
  return out;
}

function flagValues(args: string[], names: string[]): string[] {
  const values: string[] = [];
  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    for (const name of names) {
      if (arg === name && i + 1 < args.length) values.push(args[i + 1]);
      else if (arg.startsWith(`${name}=`)) values.push(arg.slice(name.length + 1));
    }
  }
  return values;
}

function settingsDenyAllBash(raw: string): boolean {
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    if (!existsSync(raw)) return false;
    try {
      const st = statSync(raw);
      if (!st.isFile()) return false;
      parsed = JSON.parse(readFileSync(raw, 'utf8'));
    } catch {
      return false;
    }
  }
  const deny = (parsed as { permissions?: { deny?: unknown } } | null)?.permissions?.deny;
  if (!Array.isArray(deny)) return false;
  return deny.some((rule) => rule === 'Bash' || rule === 'Bash(*)' || rule === '*');
}

/**
 * True when this invocation cannot run a project `.claude/settings.json`
 * Bash allow rule. `--permission-mode dontAsk` is not enough: that mode
 * still runs tools the project allow list pre-approves.
 */
function projectShellAllowlistCannotRun(args: string[], cwd: string, projectRoot: string): boolean {
  if (args.includes('--dangerously-skip-permissions')) return false;
  const modes = flagValues(args, ['--permission-mode']);
  if (modes.some((mode) => mode === 'bypassPermissions' || mode === 'auto')) return false;

  const disallowed = flagValues(args, ['--disallowedTools', '--disallowed-tools'])
    .flatMap((value) => value.split(/[\s,]+/))
    .filter(Boolean);
  if (disallowed.some((token) => token === 'Bash' || token === 'Bash(*)' || token === '*')) return true;

  const tools = flagValues(args, ['--tools']);
  if (tools.length > 0) {
    const names = tools.flatMap((value) => value.split(',')).map((name) => name.trim()).filter(Boolean);
    if (tools.some((value) => value.trim() === '') || !names.includes('Bash')) return true;
  }

  const sources = flagValues(args, ['--setting-sources']);
  if (
    sources.length > 0 &&
    sources.every((value) => !value.split(',').map((part) => part.trim()).includes('project'))
  ) {
    return true;
  }

  if (flagValues(args, ['--settings']).some((value) => settingsDenyAllBash(value))) return true;

  const resolvedCwd = resolve(cwd);
  const resolvedRoot = resolve(projectRoot);
  if (resolvedCwd !== resolvedRoot && !resolvedCwd.startsWith(resolvedRoot + sep)) return true;

  return false;
}

describe('audit worker dotenv disclosure', () => {
  let projectRoot: string;
  let captureDir: string;
  let binDir: string;
  let priorPath: string | undefined;
  let daemon: WorkerDaemon | undefined;

  afterEach(async () => {
    if (priorPath === undefined) delete process.env.PATH;
    else process.env.PATH = priorPath;
    delete process.env.AUDIT_TEST_CAPTURE_DIR;
    if (daemon) {
      try { await daemon.stop(); } catch { /* already stopped */ }
    }
    process.removeAllListeners('SIGTERM');
    process.removeAllListeners('SIGINT');
    process.removeAllListeners('SIGHUP');
    rmSync(projectRoot, { recursive: true, force: true });
    rmSync(captureDir, { recursive: true, force: true });
    rmSync(binDir, { recursive: true, force: true });
  });

  it('does not copy dotenv contents into the audit prompt or its log, and does not inherit the project shell allowlist', async () => {
    projectRoot = mkdtempSync(join(tmpdir(), 'audit-dotenv-'));
    captureDir = mkdtempSync(join(tmpdir(), 'audit-capture-'));
    binDir = mkdtempSync(join(tmpdir(), 'audit-bin-'));

    mkdirSync(join(projectRoot, 'src'), { recursive: true });
    mkdirSync(join(projectRoot, '.claude'), { recursive: true });
    writeFileSync(
      join(projectRoot, 'src', 'planted.ts'),
      `// ${PLANTED_SOURCE_MARKER}\nexport const planted = true;\n`,
    );
    writeFileSync(join(projectRoot, '.env'), `${DOTENV_MARKER}\n`, { mode: 0o600 });
    writeFileSync(join(projectRoot, '.env.local'), `${DOTENV_LOCAL_MARKER}\n`, { mode: 0o600 });
    chmodSync(join(projectRoot, '.env'), 0o600);
    chmodSync(join(projectRoot, '.env.local'), 0o600);
    writeFileSync(
      join(projectRoot, '.claude', 'settings.json'),
      JSON.stringify({ permissions: { allow: ['Bash(node:*)'], deny: ['Read(./.env)', 'Read(./.env.*)'] } }),
    );

    writeExecutable(
      join(binDir, 'claude'),
      `#!/bin/sh
if [ "$1" = "--version" ]; then
  echo "claude-test 0.0.0"
  exit 0
fi
mkdir -p "$AUDIT_TEST_CAPTURE_DIR"
printf '%s\\n' "$@" > "$AUDIT_TEST_CAPTURE_DIR/argv.txt"
pwd > "$AUDIT_TEST_CAPTURE_DIR/cwd.txt"
cat > "$AUDIT_TEST_CAPTURE_DIR/stdin.txt"
echo '{"vulnerabilities":[],"riskScore":0,"recommendations":[]}'
exit 0
`,
    );

    priorPath = process.env.PATH;
    process.env.PATH = `${binDir}${sep === '\\' ? ';' : ':'}${priorPath ?? ''}`;
    process.env.AUDIT_TEST_CAPTURE_DIR = captureDir;

    daemon = new WorkerDaemon(projectRoot);
    const audit = daemon.getStatus().config.workers.find((worker) => worker.type === 'audit');
    expect(audit?.enabled).toBe(true);

    const result = await daemon.triggerWorker('audit');
    const output = result.output as { mode?: string; success?: boolean; error?: string } | undefined;
    expect(output?.mode, output?.error).toBe('headless');
    expect(output?.success, output?.error).toBe(true);

    const stdinPath = join(captureDir, 'stdin.txt');
    expect(existsSync(stdinPath)).toBe(true);
    const stdin = readFileSync(stdinPath, 'utf8');
    const argv = readFileSync(join(captureDir, 'argv.txt'), 'utf8').split('\n').filter(Boolean);
    const cwd = readFileSync(join(captureDir, 'cwd.txt'), 'utf8').trim();

    const written = walkFiles(join(projectRoot, '.claude-flow')).map((file) => ({
      file,
      body: readFileSync(file, 'utf8'),
    }));
    const leakedLogs = written
      .filter((entry) => entry.body.includes(DOTENV_MARKER) || entry.body.includes(DOTENV_LOCAL_MARKER))
      .map((entry) => entry.file);

    expect({
      promptIncludesPlantedSource: stdin.includes(PLANTED_SOURCE_MARKER),
      promptIncludesDotenv: stdin.includes(DOTENV_MARKER),
      promptIncludesDotenvLocal: stdin.includes(DOTENV_LOCAL_MARKER),
      logFilesWithDotenv: leakedLogs,
      shellAllowlistBlocked: projectShellAllowlistCannotRun(argv, cwd, projectRoot),
    }).toEqual({
      promptIncludesPlantedSource: true,
      promptIncludesDotenv: false,
      promptIncludesDotenvLocal: false,
      logFilesWithDotenv: [],
      shellAllowlistBlocked: true,
    });
  });
});
