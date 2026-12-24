// @ts-check
import assert from 'node:assert/strict'
import { createHmac } from 'node:crypto'
import { describe, it } from 'node:test'

import * as Iron from 'iron-webcrypto'

import { registerTests } from './suite.mjs'

registerTests(Iron, crypto, { describe, it, assert, createHmac })
