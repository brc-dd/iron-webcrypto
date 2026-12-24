import { strict as assert } from 'assert'
import cryptoModule, { createHmac } from 'crypto'
import { createRequire } from 'module'

import * as IronEsm from '../dist/index.js'
import { registerTests } from './suite.mjs'

const require = createRequire(import.meta.url)
const { Crypto: PeculiarCrypto } = require('@peculiar/webcrypto')
const IronCjs = require('../dist/index.cjs')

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

const providers = [{ name: '@peculiar/webcrypto', webCrypto: new PeculiarCrypto() }]
if (cryptoModule.webcrypto) providers.push({ name: 'node webcrypto', webCrypto: cryptoModule.webcrypto })

for (const { name, webCrypto } of providers) {
  registerTests(IronEsm, webCrypto, { describe, it, assert, createHmac, label: `ESM (${name})` })
  registerTests(IronCjs, webCrypto, { describe, it, assert, createHmac, label: `CJS (${name})` })
}

;(async () => {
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

  console.log(`Node ${process.version}: ${passed} passed, ${failed} failed`)
  if (failed > 0) process.exit(1)
})().catch((err) => {
  console.error(err)
  process.exit(1)
})
