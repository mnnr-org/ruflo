/**
 * Spec for the goal_ui Vite dev server.
 *
 * These tests fail while `v3/goal_ui` runs a network-exposed Vite that embeds
 * the request suffix of `__vite-browser-external` and `__vite-optional-peer-dep`
 * into generated JavaScript without escaping. They pass once that dev server
 * no longer lets an unauthenticated client disclose files outside the project
 * or run code in the dev-server process. Binding the dev server to loopback
 * only also closes the network entry point these tests check.
 *
 * Run:
 *   cd v3/goal_ui && npm ci
 *   node --test tests/security/vite-virtual-module-dev-server.test.mjs
 */
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { pathToFileURL } from 'node:url'
import test from 'node:test'

const repoRoot = path.resolve(import.meta.dirname, '../..')
const goalUiRoot = path.join(repoRoot, 'v3/goal_ui')
const viteEntry = path.join(goalUiRoot, 'node_modules/vite/dist/node/index.js')

function requireViteInstall() {
  assert.equal(
    fs.existsSync(viteEntry),
    true,
    'Install goal_ui dependencies first: cd v3/goal_ui && npm ci',
  )
}

async function startGoalUiDevServer() {
  requireViteInstall()
  const { createServer } = await import(pathToFileURL(viteEntry).href)
  const server = await createServer({
    root: goalUiRoot,
    server: { port: 0 },
    logLevel: 'silent',
  })
  if (!server.httpServer) {
    throw new Error('goal_ui dev server did not create an HTTP server')
  }
  await server.listen()
  return server
}

function isWildcardHost(host) {
  return host === '::' || host === '0.0.0.0' || host === true
}

function listeningWildcard(address) {
  return address.address === '::' || address.address === '0.0.0.0'
}

async function request(server, urlPath) {
  const address = server.httpServer.address()
  const response = await fetch(
    `http://127.0.0.1:${address.port}${encodeURI(urlPath)}`,
  )
  return {
    status: response.status,
    body: await response.text(),
  }
}

test('network-exposed goal_ui dev server rejects virtual-module injection', async (t) => {
  const outside = fs.mkdtempSync(path.join(os.tmpdir(), 'goal-ui-vite-outside-'))
  const secret = `outside-file-${process.pid}`
  const secretPath = path.join(outside, 'secret')
  const markerPath = path.join(outside, 'executed')
  fs.writeFileSync(secretPath, secret)
  const server = await startGoalUiDevServer()
  try {
    const configuredHost = server.config.server.host
    const address = server.httpServer.address()
    assert.equal(typeof address, 'object')
    assert.equal(
      isWildcardHost(configuredHost),
      listeningWildcard(address),
      `dev server listen address ${address.address} does not match server.host ${String(configuredHost)}`,
    )
    if (!isWildcardHost(configuredHost)) {
      return
    }

    const benign = await request(
      server,
      '/@id/__vite-browser-external:fs.js',
    )
    assert.equal(benign.status, 200)
    assert.match(benign.body, /externalized for browser compatibility/)

    await t.test('__vite-browser-external does not run request-controlled code', async () => {
      fs.rmSync(markerPath, { force: true })
      const body =
        'globalThis.process.getBuiltinModule("fs").writeFileSync(' +
        JSON.stringify(markerPath) +
        ',"yes"); return "raw"'
      const runner = 'globalThis.constructor.constructor`' + body + '` ``'
      const glob = 'import.meta.glob("/no-such-glob-*",{query:' + runner + '})'
      const suffix = 'x`)\n  }\n})\n' + glob + '\n/*'
      const response = await request(
        server,
        `/@id/__vite-browser-external:${suffix}.js`,
      )
      assert.equal(
        fs.existsSync(markerPath),
        false,
        `dev server executed request-controlled code (HTTP ${response.status})`,
      )
    })

    await t.test('__vite-browser-external does not allow outside files', async () => {
      const suffix = 'x`)\n  }\n})\nimport "' + secretPath + '"\n/*'
      await request(server, `/@id/__vite-browser-external:${suffix}.js`)
      const disclosed = await request(server, `/@fs${secretPath}`)
      assert.equal(disclosed.body.includes(secret), false)
      assert.notEqual(disclosed.status, 200)
    })

    await t.test('__vite-optional-peer-dep does not allow outside files', async () => {
      const peerDep = '`); import "' + secretPath + '"; throw new Error(`'
      await request(
        server,
        `/@id/__vite-optional-peer-dep:${peerDep}:x.js`,
      )
      const disclosed = await request(server, `/@fs${secretPath}`)
      assert.equal(disclosed.body.includes(secret), false)
      assert.notEqual(disclosed.status, 200)
    })
  } finally {
    await server.close()
    fs.rmSync(outside, { recursive: true, force: true })
  }
})
