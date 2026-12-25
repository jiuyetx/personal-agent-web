import { test } from 'node:test'
import assert from 'node:assert/strict'
import worker from '../edge/worker.js'

const origin = 'https://chat.example.test'
const env = { WEBCHAT_HOST: 'chat.example.test' }

test('static assets never receive query data, cookies or OAuth state', async () => {
  const ASSETS = { async fetch(req) {
    assert.equal(req.url, origin + '/index.html')
    assert.equal(req.headers.get('cookie'), null)
    return new Response('ok')
  } }
  const result = await worker.fetch(new Request(origin + '/chat?code=synthetic', {
    headers: { Cookie: 'private=synthetic' },
  }), { ...env, ASSETS })
  assert.equal(result.headers.get('cache-control'), 'no-cache, no-transform')
  assert.match(result.headers.get('content-security-policy'), /script-src 'self';/)
  assert.equal(result.headers.get('referrer-policy'), 'no-referrer')
})

test('hashed assets stay immutable and cannot be transformed by intermediaries', async () => {
  const ASSETS = { async fetch() { return new Response('bundle') } }
  const result = await worker.fetch(new Request(origin + '/assets/index-test.js'), { ...env, ASSETS })
  assert.equal(result.headers.get('cache-control'), 'public, max-age=31536000, immutable, no-transform')
})

test('edge rejects unexpected hosts, paths and oversized bodies', async () => {
  for (const [url, init, status] of [
    ['https://other.example.test/chat', {}, 400],
    [origin + '/v1/other', {}, 404],
    [origin + '/chat', { method: 'POST' }, 404],
    [origin + '/v1/chat', { method: 'POST', headers: { 'content-length': '32769' } }, 413],
  ]) {
    assert.equal((await worker.fetch(new Request(url, init), env)).status, status)
  }
})

test('chat preserves streaming response and bypasses caches', async t => {
  const response = new Response('data: hello\n\n', { headers: { 'content-type': 'text/event-stream' } })
  t.mock.method(globalThis, 'fetch', async (req, opts) => {
    assert.equal(req.url, origin + '/v1/chat')
    assert.equal(opts.cache, 'no-store')
    assert.equal(opts.redirect, 'manual')
    return response
  })
  assert.equal(await worker.fetch(new Request(origin + '/v1/chat', { method: 'POST' }), env), response)
})
