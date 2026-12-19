import { defineConfig, type UserConfig } from 'tsdown'

const config: UserConfig = defineConfig({
  entry: ['src/index.ts', 'src/legacy.ts'],
  platform: 'neutral',
  target: 'es2024',
  dts: true,
  outputOptions: {
    comments: { jsdoc: false },
  },
  publint: true,
  attw: true,
  failOnWarn: true,
})

export default config
