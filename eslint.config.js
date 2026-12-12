import js from '@eslint/js'
import globals from 'globals'
import tseslint from 'typescript-eslint'

/**
 * Minimal flat config: ESLint recommended + typescript-eslint recommended, plus two
 * house rules. No type-aware rule sets on purpose — they slow CI down and are not
 * needed for this repo's small, strictly-typed surface.
 *
 * `scripts/rig/**` is temporary DSH experiment scaffolding owned by another task; it
 * is excluded so its in-progress state cannot break the repo-wide lint gate.
 */
export default tseslint.config(
  {
    ignores: [
      '**/node_modules/**',
      '**/dist/**',
      '**/coverage/**',
      'scripts/rig/**',
      '**/.vitest-*/**',
    ],
  },
  js.configs.recommended,
  ...tseslint.configs.recommended,
  {
    files: ['**/*.{js,mjs,cjs}'],
    languageOptions: { globals: globals.node },
  },
  {
    files: ['**/*.ts', '**/*.tsx'],
    rules: {
      '@typescript-eslint/consistent-type-imports': [
        'error',
        { prefer: 'type-imports', fixStyle: 'inline-type-imports' },
      ],
      '@typescript-eslint/no-unused-vars': [
        'error',
        { argsIgnorePattern: '^_', varsIgnorePattern: '^_', caughtErrorsIgnorePattern: '^_' },
      ],
    },
  },
)
