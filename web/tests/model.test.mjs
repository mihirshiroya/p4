import test from 'node:test'
import assert from 'node:assert/strict'
import { matches, severity, buckets } from '../src/model.ts'

test('search combines incident metadata and network evidence, respecting status', () => {
  const alert = { risk: 80, src_ip: '192.0.2.5' }
  const incident = { assignee: 'Ada', status: 'open' }
  for (const term of ['ada', ' HIGH ', '192.0.2']) assert.equal(matches(alert, incident, term, 'open'), true)
  assert.equal(matches(alert, incident, 'ada', 'closed'), false)
  assert.deepEqual([59, 60, 79, 80].map(severity), ['Low', 'Medium', 'Medium', 'High'])
})

test('alert histogram handles empty, identical, unordered and endpoint times', () => {
  const flow = (timestamp) => ({ timestamp })
  const a = flow('2025-01-01'),
    b = flow('2025-01-02'),
    c = flow('2025-01-03')
  assert.deepEqual(buckets([], 2).bins, [0, 0])
  assert.deepEqual(buckets([a, a], 2).bins, [0, 2])
  assert.deepEqual(buckets([c, a, c, b], 3).bins, [1, 1, 2])
})

import { changes, contentType, revisions } from '../src/model.ts'

test('import media types distinguish tabular and Zeek files', () => {
  assert.equal(contentType('flows.CSV'), 'text/csv')
  assert.equal(contentType('flows.parquet'), 'application/vnd.apache.parquet')
  assert.equal(contentType('conn.log'), 'application/x-ndjson')
  assert.equal(contentType('flows.jsonl'), 'application/x-ndjson')
})

test('revision parser tolerates fragmented SSE lines, heartbeat and multiple frames', () => {
  const { pending, values } = revisions(': heartbeat\r\n\r\ndata: 1\r\n\r\ndat')
  assert.deepEqual(values, ['1'])
  assert.deepEqual(revisions(pending + 'a:2\n\ndata: 3\n\n'), { pending: '', values: ['2', '3'] })
})

test('incident patches only send changed fields plus a nonempty note', () => {
  const form = new FormData()
  const initial = { status: 'open', severity: 'high', assignee: 'Ada', disposition: '' }
  for (const [k, v] of Object.entries(initial)) form.set(k, v)
  form.set('tags', 'scan, demo,scan, ')
  form.set('note', '  verified ')
  form.set('severity', 'critical')
  assert.deepEqual(changes({ ...initial, tags: [] }, form), {
    tags: ['scan', 'demo'],
    note: 'verified',
    severity: 'critical',
  })
})
