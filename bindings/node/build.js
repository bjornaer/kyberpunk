// Builds the native addon (crates/kyberpunk-node) and copies it to ./kyberpunk.node.
const { execFileSync } = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');

const root = path.join(__dirname, '..', '..');
const release = process.argv.includes('--release');
execFileSync('cargo', ['build', '-p', 'kyberpunk-node', '--locked', ...(release ? ['--release'] : [])], {
  cwd: root,
  stdio: 'inherit',
});
const name = { darwin: 'libkyberpunk_node.dylib', win32: 'kyberpunk_node.dll' }[process.platform] ?? 'libkyberpunk_node.so';
const dest = path.join(__dirname, 'kyberpunk.node');
// New file, not an overwrite: macOS kills processes that load a signed binary changed in place.
fs.rmSync(dest, { force: true });
fs.copyFileSync(path.join(root, 'target', release ? 'release' : 'debug', name), dest);
