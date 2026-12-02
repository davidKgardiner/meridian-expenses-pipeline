// 1. Load the security plugin for ESLint
const pluginSecurity = require('eslint-plugin-security');

// 2. Export the settings so ESLint knows which files to scan and which rules fail the build
module.exports = [
  // Start with the plugin's default recommended security rules
  pluginSecurity.configs.recommended,
  {
    // Scan all JavaScript (.js) files in our project
    files: ['**/*.js'],

    // Skip the huge node_modules folder (third-party packages)
    ignores: ['node_modules/**'],

    // Set our fail vs. warn thresholds:
    // 'error' = FAILS the build (blocks Pull Request)
    // 'warn'  = Prints a warning only (lets Pull Request pass)
    rules: {
      'security/detect-child-process': 'error',         // Block dangerous OS shell commands
      'security/detect-eval-with-expression': 'error',  // Block eval() code execution
      'security/detect-non-literal-fs-filename': 'error', // Block unsafe file path inputs
      'security/detect-object-injection': 'warn',       // Warn only (too many false alarms on obj[key])
    },
  },
];