import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import vm from 'node:vm'
import ts from 'typescript'

const file = 'cli.ts'
const source = readFileSync(new URL(`../src/${file}`, import.meta.url), 'utf8')
const ast = ts.createSourceFile(file, source, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS)

function declaration(name) {
  const node = ast.statements.find(statement => {
    if (ts.isFunctionDeclaration(statement)) return statement.name?.text === name
    if (ts.isVariableStatement(statement)) {
      return statement.declarationList.declarations.some(item => item.name.getText(ast) === name)
    }
    return false
  })
  assert.ok(node, `Missing ${name}`)
  // Exported declarations carry their modifier; the VM script must not.
  return node.getText(ast).replace(/^export\s+/, '')
}

const parseSoterCallStats = vm.runInNewContext(
  ts.transpileModule(
    [
      declaration('SOTER_CALL_KEYS'),
      declaration('MAX_SOTER_CALL_WITH_APPS'),
      declaration('parseCanonicalJson'),
      declaration('isRecord'),
      declaration('hasOnlyKeys'),
      declaration('parseSoterCallStats'),
      'parseSoterCallStats',
    ].join('\n'),
    { compilerOptions: { target: ts.ScriptTarget.ES2022 } },
  ).outputText,
  {},
)

test('per-caller table parses beside the totals', () => {
  // The published table is ordered by uid, which is also how JSON.stringify
  // reorders integer-like keys; the canonical check depends on that order.
  const stats = parseSoterCallStats('{"hal":0,"service":2,"refused":0,"updated_at":5,"apps":{"10081":7,"10221":2}}')
  assert.equal(stats.apps['10221'], 2)
  assert.equal(stats.apps['10081'], 7)
})

test('snapshots without a per-caller table still parse', () => {
  const stats = parseSoterCallStats('{"hal":0,"service":2,"refused":0,"updated_at":5}')
  assert.equal(Object.keys(stats.apps).length, 0)
})

test('invalid per-caller tables are rejected', () => {
  assert.throws(() => parseSoterCallStats('{"hal":0,"service":2,"refused":0,"updated_at":5,"apps":{"010221":2}}'))
  assert.throws(() => parseSoterCallStats('{"hal":0,"service":2,"refused":0,"updated_at":5,"apps":{"10221":-1}}'))
  assert.throws(() => parseSoterCallStats('{"hal":0,"service":2,"refused":0,"updated_at":5,"apps":{"10221":1.5}}'))
  assert.throws(() => parseSoterCallStats('{"hal":0,"service":2,"refused":0,"updated_at":5,"apps":[]}'))
})

test('canonical counters parse into camel-case fields', () => {
  const stats = parseSoterCallStats('{"hal":4,"service":3,"refused":1,"updated_at":17}')
  assert.equal(stats.hal, 4)
  assert.equal(stats.service, 3)
  assert.equal(stats.refused, 1)
  assert.equal(stats.updatedAt, 17)
})

test('zeroed counters are accepted after a restart', () => {
  const stats = parseSoterCallStats('{"hal":0,"service":0,"refused":0,"updated_at":0}')
  assert.equal(stats.hal + stats.service, 0)
})

test('non-canonical or reordered payloads are rejected', () => {
  assert.throws(() => parseSoterCallStats('{ "hal": 0, "service": 0, "refused": 0, "updated_at": 0 }'))
  assert.throws(() => parseSoterCallStats('{"service":0,"hal":0,"refused":0,"updated_at":0}'))
})

test('missing, unknown or invalid counters are rejected', () => {
  assert.throws(() => parseSoterCallStats('{"hal":0,"service":0,"refused":0}'))
  assert.throws(() => parseSoterCallStats('{"hal":0,"service":0,"refused":0,"updated_at":0,"extra":0}'))
  assert.throws(() => parseSoterCallStats('{"hal":-1,"service":0,"refused":0,"updated_at":0}'))
  assert.throws(() => parseSoterCallStats('{"hal":1.5,"service":0,"refused":0,"updated_at":0}'))
  assert.throws(() => parseSoterCallStats('{"hal":"1","service":0,"refused":0,"updated_at":0}'))
  assert.throws(() => parseSoterCallStats('{"hal":9007199254740992,"service":0,"refused":0,"updated_at":0}'))
  assert.throws(() => parseSoterCallStats('not json'))
})
