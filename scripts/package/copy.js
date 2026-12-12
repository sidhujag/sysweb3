/**
 * This file only purpose is to copy files before npm publish and strip churn/security sensitive metadata from package.json
 *
 * **NOTE:**
 * 👉 This file should not use any 3rd party dependency
 */
const { writeFileSync, copyFileSync, existsSync } = require('fs');
const { resolve } = require('path');

main();

function main() {
  const projectRoot = resolve('./');
  const distPath = resolve(projectRoot, 'dist');
  const packageJson = require(resolve(projectRoot, 'package.json'));

  const distPackageJson = createDistPackageJson(packageJson);

  for (const name of ['README.md', 'CHANGELOG.md', 'LICENSE.md', '.npmignore']) {
    let source = resolve(projectRoot, name);
    // The core and utils packages track readme.md on case-sensitive filesystems.
    if (name === 'README.md' && !existsSync(source)) {
      source = resolve(projectRoot, 'readme.md');
    }
    if (existsSync(source)) copyFileSync(source, resolve(distPath, name));
  }

  writeFileSync(resolve(distPath, 'package.json'), distPackageJson);
}

/**
 * @param {typeof packageJson} packageConfig
 * @return {string}
 */
function createDistPackageJson(packageConfig) {
  const {
    devDependencies,
    scripts,
    engines,
    config,
    husky,
    'lint-staged': lintStaged,
    ...distPackageJson
  } = packageConfig;

  return JSON.stringify(distPackageJson, null, 2);
}
