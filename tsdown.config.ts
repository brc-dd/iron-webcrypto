import { defineConfig, type UserConfig } from 'tsdown'

const config: UserConfig = defineConfig({
  entry: ['src/index.ts', 'src/legacy.ts'],
  platform: 'neutral',
  target: 'es2024',
  dts: { generator: 'tsrs' },
  outputOptions: {
    comments: { jsdoc: false },
  },
  publint: true,
  failOnWarn: true,
  suppressWarnings: ['tsrs support is highly experimental'],
})

export default config
