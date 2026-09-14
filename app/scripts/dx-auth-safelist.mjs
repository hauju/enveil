// Regenerate auth CSS tokens with the Bun runtime already used for Tailwind.
import { readFileSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { execFileSync } from 'node:child_process';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
try {
  // dx-auth arrives by git tag, so ask cargo where it actually resolved. This
  // also follows the .cargo/config.toml patch when developing against a local
  // dx-kit checkout.
  const metadata = JSON.parse(
    execFileSync('cargo', ['metadata', '--format-version', '1'], {
      cwd: root,
      encoding: 'utf8',
      maxBuffer: 64 * 1024 * 1024,
    }),
  );
  const pkg = metadata.packages.find((p) => p.name === 'dx-auth');
  if (!pkg) throw new Error('dx-auth is not in the dependency graph');
  const auth = dirname(pkg.manifest_path);
  const version = pkg.version;
  const tokens = new Set();
  for (const page of ['src/login_page.rs', 'src/local_login_page.rs']) {
    const source = readFileSync(resolve(auth, page), 'utf8');
    for (const match of source.matchAll(/"((?:[^"\\]|\\.)*)"/g)) {
      for (const token of match[1].split(/\s+/)) {
        if (/^[A-Za-z0-9_:\-./\[\]#%!]+$/.test(token) && /[A-Za-z]/.test(token) && !token.includes('://')) tokens.add(token);
      }
    }
  }
  const header = `<!--
  dx-auth LoginPage + LocalLoginPage safelist (dx-auth v${version}).

  Shared login-page classes are listed here for the app stylesheet.
  this file is an @source in tailwind.css. Regenerate with \`just safelist\`
  whenever the dx-auth pin moves.
-->
`;
  writeFileSync(resolve(root, 'safelist-dx-auth.html'), header + '<div class="' + [...tokens].sort().join(' ') + '"></div>\n');
  console.log(`Wrote safelist-dx-auth.html with ${tokens.size} tokens from dx-auth v${version}`);
} catch (error) {
  console.error(`Safelist generation failed: ${error.message}`);
  process.exitCode = 1;
}
