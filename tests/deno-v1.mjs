// @ts-check
import assert from 'node:assert/strict'
import { createHmac } from 'node:crypto'

import * as Iron from '../mod.ts'
import { registerTests } from './suite.mjs'

/** @type {Array<{ name: string; fn: () => unknown }>} */
const suites = []
/** @type {string[]} */
const prefix = []

/**
 * @param {string} name
 * @param {() => void} fn
 */
function describe(name, fn) {
  prefix.push(name)
  fn()
  prefix.pop()
}

/**
 * @param {string} name
 * @param {() => unknown} fn
 */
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

const deno = /** @type {{ Deno?: { version?: { deno?: string }; exit(code: number): never } }} */ (globalThis).Deno
console.log(`Deno ${deno?.version?.deno ?? 'unknown'}: ${passed} passed, ${failed} failed`)
if (failed > 0) deno?.exit(1)
