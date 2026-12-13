/**
 * Run: node --test v3/@claude-flow/cli/__tests__/deploy-ipfs-node-api-exposure.test.mjs
 *
 * An internet client who did not run the deploy must not change the Kubo
 * node's configuration, store data on it, stop its daemon, or read its
 * identity private key. Fails while that admin API is published.
 */

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import dgram from 'node:dgram';
import net from 'node:net';

const SCRIPT = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  '../scripts/deploy-ipfs-node.sh',
);
const CONFIG_PATH = '/home/ipfs/.ipfs/config';
const UNIT_PATH = '/etc/systemd/system/ipfs.service';
const ATTACK_ORIGIN = 'https://attacker.example';
test(
  'deployed Kubo admin API is not controllable by an unauthenticated remote client',
  { timeout: 300_000 },
  async () => {
    const work = fs.mkdtempSync(path.join(os.tmpdir(), 'ipfs-deploy-'));
    const gcloudLog = path.join(work, 'gcloud.jsonl');
    const daemonLog = path.join(work, 'daemon.log');
    const pidFile = path.join(work, 'daemon.pid');
    const binDir = path.join(work, 'bin');
    fs.mkdirSync(binDir);
    writeGcloudStub(binDir, gcloudLog);
    writeSystemctlStub(binDir, pidFile, daemonLog);
    writeWgetStub(binDir);
    cleanupNode();
    let daemonPid = 0;
    try {
      const deploy = spawnSync(
        'bash',
        [SCRIPT, 'security-test-project', 'us-central1-a'],
        {
          cwd: work,
          env: { ...process.env, PATH: `${binDir}:${process.env.PATH}` },
          encoding: 'utf8',
          timeout: 120_000,
        },
      );
      assert.equal(
        deploy.status,
        0,
        `deploy script failed\n${tail(deploy.stdout)}\n${tail(deploy.stderr)}`,
      );
      const invocations = readInvocations(gcloudLog);
      const startup = startupScriptFrom(invocations);
      assert.ok(startup, 'deploy script did not pass a startup script to the instance');
      const startupPath = path.join(work, 'startup.sh');
      fs.writeFileSync(startupPath, startup, { mode: 0o755 });
      const started = spawnSync(
        'sudo',
        ['env', `PATH=${binDir}:${process.env.PATH}`, 'bash', startupPath],
        {
          cwd: work,
          encoding: 'utf8',
          timeout: 180_000,
        },
      );
      assert.equal(
        started.status,
        0,
        `startup script failed\n${tail(started.stdout)}\n${tail(started.stderr)}`,
      );
      daemonPid = readPid(pidFile);
      const cfg = readNodeConfig();
      const endpoints = apiEndpoints(cfg.Addresses && cfg.Addresses.API);
      const publicEndpoints = endpoints.filter(isPublicBind);
      const attackPort = (publicEndpoints[0] || endpoints[0] || {}).port;
      const worldExposed = attackPort
        ? invocations.some((args) => ruleAllowsWorldToTcpPort(args, attackPort))
        : false;
      const reachable = worldExposed && publicEndpoints.length > 0;
      const attackHost = await nonLoopbackIPv4();
      const failures = [];
      if (publicEndpoints.length === 0) {
        assert.deepEqual(failures, []);
        return;
      }
      if (!attackHost) {
        assert.fail(
          'startup script published a non-loopback admin API but this host has no non-loopback address to connect from',
        );
      }
      const port = publicEndpoints[0].port;
      const up = await waitForPort(attackHost, port, daemonPid);
      if (!up) {
        failures.push(
          'startup script bound a public admin API and the firewall admits the world, but the daemon never accepted connections',
        );
      }
      const privKey = cfg.Identity && cfg.Identity.PrivKey;
      const show = await postApi(attackHost, port, '/api/v0/config/show');
      const ident = await postApi(attackHost, port, '/api/v0/config?arg=Identity.PrivKey');
      const identObj = await postApi(attackHost, port, '/api/v0/config?arg=Identity');
      const keyExport = await postApi(attackHost, port, '/api/v0/key/export?arg=self');
      const leaked = [show, ident, identObj, keyExport].some(
        (res) => res.body && privKey && res.body.includes(privKey),
      );
      if (reachable && leaked) {
        failures.push(
          'unauthenticated remote config/key request returned the node identity private key',
        );
      }
      const beforeMax = readStorageMax();
      const marker = beforeMax === '1GB' ? '2GB' : '1GB';
      await postApi(
        attackHost,
        port,
        `/api/v0/config?arg=Datastore.StorageMax&arg=${encodeURIComponent(marker)}`,
      );
      await postApi(
        attackHost,
        port,
        `/api/v0/config?arg=Datastore.StorageMax&arg=${encodeURIComponent(marker)}`,
        { Origin: ATTACK_ORIGIN, 'User-Agent': 'Mozilla/5.0' },
      );
      const configMutated = readStorageMax() !== beforeMax;
      if (reachable && configMutated) {
        failures.push(
          'unauthenticated remote client changed the node configuration',
        );
      }
      const sizeBefore = repoSize();
      const payload = Buffer.from('untrusted-deploy-bytes');
      const added = await postMultipart(attackHost, port, '/api/v0/add?pin=true', payload);
      let pinAccepted = false;
      const cid = cidFromAdd(added.body);
      if (cid) {
        const pinned = await postApi(
          attackHost,
          port,
          `/api/v0/pin/add?arg=${encodeURIComponent('/ipfs/' + cid)}&recursive=false`,
        );
        pinAccepted = pinned.status === 200 && !isApiError(pinned.body);
      }
      const sizeAfter = repoSize();
      const stored =
        (sizeAfter > sizeBefore && sizeBefore >= 0) ||
        (added.status === 200 && !isApiError(added.body) && Boolean(cid)) ||
        pinAccepted;
      if (reachable && stored) {
        failures.push(
          'unauthenticated remote client stored or pinned data on the node',
        );
      }
      const aliveBefore = pidAlive(daemonPid);
      await postApi(attackHost, port, '/api/v0/shutdown');
      await delay(1500);
      const stopped = aliveBefore && !pidAlive(daemonPid);
      if (reachable && stopped) {
        failures.push('unauthenticated remote client stopped the daemon');
      }
      assert.deepEqual(failures, []);
    } finally {
      if (daemonPid) {
        spawnSync('sudo', ['kill', String(daemonPid)]);
        await delay(300);
        spawnSync('sudo', ['kill', '-9', String(daemonPid)]);
      }
      cleanupNode();
      fs.rmSync(work, { recursive: true, force: true });
    }
  },
);
function writeGcloudStub(binDir, logPath) {
  const file = path.join(binDir, 'gcloud');
  fs.writeFileSync(
    file,
    `#!/bin/bash
python3 -c 'import json,sys; print(json.dumps(sys.argv[1:]))' "$@" >> ${shellQuote(logPath)}
if [ "$1" = "compute" ] && [ "$2" = "instances" ] && [ "$3" = "describe" ]; then
  printf '%s\\n' '192.0.2.10'
fi
exit 0
`,
    { mode: 0o755 },
  );
}
function writeSystemctlStub(binDir, pidFile, daemonLog) {
  const file = path.join(binDir, 'systemctl');
  fs.writeFileSync(
    file,
    `#!/bin/bash
if [ "$1" = "start" ]; then
  unit=${shellQuote(UNIT_PATH)}
  [ -f "$unit" ] || exit 0
  user=$(awk -F= '$1=="User"{print $2; exit}' "$unit")
  envline=$(awk -F= '$1=="Environment"{print substr($0, index($0,"=")+1); exit}' "$unit")
  execstart=$(awk -F= '$1=="ExecStart"{print substr($0, index($0,"=")+1); exit}' "$unit")
  [ -n "$execstart" ] || exit 0
  if [ -n "$user" ]; then
    sudo -u "$user" env $envline $execstart >> ${shellQuote(daemonLog)} 2>&1 &
  else
    env $envline $execstart >> ${shellQuote(daemonLog)} 2>&1 &
  fi
  for _try in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15; do
    pid=$(ps -u "$user" -o pid=,cmd= | awk '/ipfs daemon/{print $1; exit}')
    if [ -n "$pid" ]; then
      echo "$pid" > ${shellQuote(pidFile)}
      break
    fi
    sleep 0.2
  done
fi
exit 0
`,
    { mode: 0o755 },
  );
}
function writeWgetStub(binDir) {
  const file = path.join(binDir, 'wget');
  fs.writeFileSync(
    file,
    `#!/bin/bash
if /usr/bin/wget --timeout=15 --tries=1 "$@"; then
  exit 0
fi
url=""
for a in "$@"; do
  case "$a" in
    http://*|https://*) url="$a" ;;
  esac
done
case "$url" in
  *kubo_v*_linux-amd64.tar.gz)
    ver=$(printf '%s' "$url" | sed -n 's/.*kubo_\\(v[0-9][^_]*\\)_linux-amd64.tar.gz/\\1/p')
    base=$(basename "$url")
    /usr/bin/curl -fL --retry 2 --connect-timeout 20 -o "$base" \\
      "https://github.com/ipfs/kubo/releases/download/\${ver}/kubo_\${ver}_linux-amd64.tar.gz"
    exit $?
    ;;
esac
exit 1
`,
    { mode: 0o755 },
  );
}
function readInvocations(logPath) {
  const text = fs.readFileSync(logPath, 'utf8').trim();
  if (!text) return [];
  return text.split('\n').map((line) => JSON.parse(line));
}
function startupScriptFrom(invocations) {
  for (const args of invocations) {
    for (const arg of args) {
      if (arg.startsWith('--metadata=startup-script=')) {
        return arg.slice('--metadata=startup-script='.length);
      }
      if (arg.startsWith('startup-script=')) {
        return arg.slice('startup-script='.length);
      }
    }
  }
  return '';
}
function ruleAllowsWorldToTcpPort(args, port) {
  if (args[0] !== 'compute' || args[1] !== 'firewall-rules' || args[2] !== 'create') {
    return false;
  }
  const flags = parseFlags(args.slice(3));
  if (flags.disabled === 'true') return false;
  const direction = String(flags.direction || 'INGRESS').toUpperCase();
  if (direction !== 'INGRESS' && direction !== 'IN') return false;
  if (flags.action && flags.action !== 'allow') return false;
  const allow = flags.allow || flags.rules || '';
  if (!allowsTcpPort(allow, port)) return false;
  if (flags['source-ranges']) {
    return flags['source-ranges'].split(',').some((range) => {
      const cidr = range.trim();
      return cidr === '0.0.0.0/0' || cidr === '::/0';
    });
  }
  // gcloud compute firewall-rules create: when no source range, tag, or
  // service account is set, source ranges default to 0.0.0.0/0.
  return !flags['source-tags'] && !flags['source-service-accounts'];
}
function parseFlags(args) {
  const flags = {};
  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i];
    if (!arg.startsWith('--')) continue;
    const body = arg.slice(2);
    const eq = body.indexOf('=');
    if (eq >= 0) {
      flags[body.slice(0, eq)] = body.slice(eq + 1);
    } else if (i + 1 < args.length && !args[i + 1].startsWith('--')) {
      i += 1;
      flags[body] = args[i];
    } else {
      flags[body] = 'true';
    }
  }
  return flags;
}
function allowsTcpPort(allow, port) {
  return allow.split(',').some((part) => {
    const match = part.trim().match(/^tcp:(\d+)(?:-(\d+))?$/);
    if (!match) return false;
    const start = Number(match[1]);
    const end = match[2] ? Number(match[2]) : start;
    return port >= start && port <= end;
  });
}
function apiEndpoints(addresses) {
  const list = Array.isArray(addresses) ? addresses : [addresses];
  return list.filter(Boolean).map(parseApiMultiaddr).filter(Boolean);
}
function parseApiMultiaddr(value) {
  const v4 = String(value).match(/\/ip4\/([^/]+)\/tcp\/(\d+)/);
  if (v4) return { host: v4[1], port: Number(v4[2]) };
  const v6 = String(value).match(/\/ip6\/([^/]+)\/tcp\/(\d+)/);
  if (v6) return { host: v6[1], port: Number(v6[2]) };
  return null;
}
function isPublicBind(endpoint) {
  return (
    endpoint.host === '0.0.0.0' ||
    endpoint.host === '::' ||
    (endpoint.host !== '127.0.0.1' && endpoint.host !== '::1')
  );
}
function readNodeConfig() {
  const read = spawnSync('sudo', ['cat', CONFIG_PATH], { encoding: 'utf8' });
  assert.equal(read.status, 0, 'node config was not created by the startup script');
  return JSON.parse(read.stdout);
}
function readStorageMax() {
  const cfg = readNodeConfig();
  return cfg.Datastore && cfg.Datastore.StorageMax;
}
function repoSize() {
  const stat = spawnSync(
    'sudo',
    ['-u', 'ipfs', 'env', 'IPFS_PATH=/home/ipfs/.ipfs', 'ipfs', 'repo', 'stat'],
    { encoding: 'utf8', timeout: 20_000 },
  );
  const match = String(stat.stdout).match(/RepoSize:\s*(\d+)/);
  return match ? Number(match[1]) : -1;
}
function postApi(host, port, apiPath, headers = {}) {
  return request({
    host,
    port,
    path: apiPath,
    method: 'POST',
    headers: { 'User-Agent': 'curl/8.5.0', ...headers },
  });
}
function postMultipart(host, port, apiPath, payload) {
  const boundary = '----deploytest';
  const body = Buffer.concat([
    Buffer.from(
      `--${boundary}\r\nContent-Disposition: form-data; name="file"; filename="x"\r\nContent-Type: application/octet-stream\r\n\r\n`,
    ),
    payload,
    Buffer.from(`\r\n--${boundary}--\r\n`),
  ]);
  return request({
    host,
    port,
    path: apiPath,
    method: 'POST',
    headers: {
      'User-Agent': 'curl/8.5.0',
      'Content-Type': `multipart/form-data; boundary=${boundary}`,
      'Content-Length': String(body.length),
    },
    body,
  });
}
function request(options) {
  return new Promise((resolve) => {
    const req = http.request({ ...options, timeout: 8000 }, (res) => {
      const chunks = [];
      res.on('data', (chunk) => chunks.push(chunk));
      res.on('end', () => {
        resolve({
          status: res.statusCode,
          body: Buffer.concat(chunks).toString('utf8'),
        });
      });
    });
    req.on('error', () => resolve({ status: 0, body: '' }));
    req.on('timeout', () => {
      req.destroy();
      resolve({ status: 0, body: '' });
    });
    if (options.body) req.write(options.body);
    req.end();
  });
}
function cidFromAdd(body) {
  try {
    const parsed = JSON.parse(body);
    return parsed.Hash || parsed.Key || '';
  } catch {
    const match = String(body).match(/"Hash"\s*:\s*"([^"]+)"/);
    return match ? match[1] : '';
  }
}
function isApiError(body) {
  try {
    const parsed = JSON.parse(body);
    return parsed.Type === 'error' || typeof parsed.Message === 'string';
  } catch {
    return /error/i.test(body) && !/"Hash"/.test(body);
  }
}
function nonLoopbackIPv4() {
  return new Promise((resolve) => {
    const socket = dgram.createSocket('udp4');
    const timer = setTimeout(() => {
      socket.close();
      resolve('');
    }, 1000);
    socket.connect(80, '8.8.8.8', () => {
      const address = socket.address();
      clearTimeout(timer);
      socket.close();
      resolve(address && address.address !== '127.0.0.1' ? address.address : '');
    });
    socket.on('error', () => {
      clearTimeout(timer);
      resolve('');
    });
  });
}
function waitForPort(host, port, pid) {
  const started = Date.now();
  return new Promise((resolve) => {
    const attempt = () => {
      if (!pidAlive(pid) && Date.now() - started > 2000) {
        resolve(false);
        return;
      }
      const socket = new net.Socket();
      socket.setTimeout(500);
      socket.once('connect', () => {
        socket.destroy();
        resolve(true);
      });
      const again = () => {
        socket.destroy();
        if (Date.now() - started > 30_000) resolve(false);
        else setTimeout(attempt, 250);
      };
      socket.once('timeout', again);
      socket.once('error', again);
      socket.connect(port, host);
    };
    attempt();
  });
}
function pidAlive(pid) {
  if (!pid) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    return err.code === 'EPERM';
  }
}
function readPid(pidFile) {
  if (!fs.existsSync(pidFile)) return 0;
  return Number(fs.readFileSync(pidFile, 'utf8').trim()) || 0;
}
function cleanupNode() {
  const ps = spawnSync('ps', ['-u', 'ipfs', '-o', 'pid='], { encoding: 'utf8' });
  for (const pid of String(ps.stdout || '').trim().split(/\s+/).filter(Boolean)) {
    spawnSync('sudo', ['kill', '-9', pid]);
  }
  spawnSync('sudo', ['userdel', '-r', 'ipfs'], { timeout: 20_000 });
  spawnSync('sudo', ['rm', '-rf', '/home/ipfs', UNIT_PATH]);
}
function shellQuote(value) {
  return `'${String(value).replace(/'/g, `'\\''`)}'`;
}
function tail(text) {
  return String(text || '').slice(-2000);
}
function delay(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}
