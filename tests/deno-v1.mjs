import assert from 'node:assert/strict'
import { createHmac } from 'node:crypto'

import * as Iron from '../mod.ts'
import { registerTests } from './suite.mjs'

const suites = []
const prefix = []

function describe(name, fn) {
  prefix.push(name)
  fn()
  prefix.pop()
}

function it(name, fn) {
  suites.push({ name: `${prefix.join(' > ')} > ${name}`, fn })
}

registerTests(Iron, crypto, { describe, it, assert, createHmac, label: 'Deno v1 (mod.ts)' })

let passed = 0
let failed = 0

for (const testCase of suites) {
  try {
    await testCase.fn()
    passed++
  } catch (err) {
    failed++
    console.error(`FAIL ${testCase.name}`)
    console.error(err)
  }
}

console.log(`Deno ${globalThis.Deno?.version?.deno ?? 'unknown'}: ${passed} passed, ${failed} failed`)
if (failed > 0) globalThis.Deno.exit(1)
