import { describe, it } from 'node:test'

import * as Iron from 'iron-webcrypto'

import { registerTests } from './suite.mjs'

registerTests(Iron, crypto, { describe, it })
