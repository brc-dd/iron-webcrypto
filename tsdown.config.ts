import { defineConfig, type UserConfig } from 'tsdown'

const config: UserConfig = defineConfig({
  entry: ['src/index.ts'],
  format: ['esm', 'cjs'],
  platform: 'neutral',
  target: 'es2020',
  dts: { generator: 'tsrs' },
  outputOptions: { comments: { jsdoc: false } },
  publint: true,
  failOnWarn: true,
  suppressWarnings: ['tsrs support is experimental'],
})

export default config
