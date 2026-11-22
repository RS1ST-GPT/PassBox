/**
 * PassBox Extension Packaging Script
 *
 * Bundles the extension files into clean, browser-specific production .zip archives:
 *   - dist/passbox-chrome.zip  (Manifest V3 with background.service_worker)
 *   - dist/passbox-firefox.zip (Manifest V3 with background.scripts)
 */

const fs = require('node:fs');
const path = require('node:path');
const { execSync } = require('node:child_process');

const ROOT_DIR = path.resolve(__dirname, '..');
const EXT_DIR = path.resolve(ROOT_DIR, 'packages', 'extension');
const DIST_DIR = path.resolve(ROOT_DIR, 'dist');

if (!fs.existsSync(DIST_DIR)) {
  fs.mkdirSync(DIST_DIR, { recursive: true });
}

const chromeBuildDir = path.join(DIST_DIR, 'chrome-build');
const firefoxBuildDir = path.join(DIST_DIR, 'firefox-build');
const chromeZip = path.join(DIST_DIR, 'passbox-chrome.zip');
const firefoxZip = path.join(DIST_DIR, 'passbox-firefox.zip');

function copyFolderSync(from, to) {
  if (fs.existsSync(to)) fs.rmSync(to, { recursive: true, force: true });
  fs.mkdirSync(to, { recursive: true });

  for (const item of fs.readdirSync(from)) {
    if (item === 'node_modules' || item === 'package.json' || item.startsWith('.')) continue;
    const srcPath = path.join(from, item);
    const destPath = path.join(to, item);
    if (fs.statSync(srcPath).isDirectory()) {
      copyFolderSync(srcPath, destPath);
    } else {
      fs.copyFileSync(srcPath, destPath);
    }
  }
}

function zipDirectory(sourceDir, outZip) {
  if (fs.existsSync(outZip)) fs.unlinkSync(outZip);

  if (process.platform === 'win32') {
    const pwshScript = `
      Add-Type -AssemblyName System.IO.Compression.FileSystem;
      [System.IO.Compression.ZipFile]::CreateFromDirectory('${sourceDir.replace(/\\/g, '\\\\')}', '${outZip.replace(/\\/g, '\\\\')}');
    `;
    execSync(`powershell.exe -NoProfile -NonInteractive -Command "${pwshScript.replace(/\r?\n/g, ' ')}"`, { stdio: 'pipe' });
  } else {
    execSync(`cd "${sourceDir}" && zip -r "${outZip}" .`, { stdio: 'pipe' });
  }
}

console.log('📦 Packaging PassBox extension...');

try {
  const baseManifest = JSON.parse(fs.readFileSync(path.join(EXT_DIR, 'manifest.json'), 'utf8'));

  // 1. Prepare Firefox package (uses background.scripts)
  copyFolderSync(EXT_DIR, firefoxBuildDir);
  const firefoxManifest = {
    ...baseManifest,
    background: {
      scripts: ['crypto.js', 'background.js'],
    },
  };
  fs.writeFileSync(path.join(firefoxBuildDir, 'manifest.json'), JSON.stringify(firefoxManifest, null, 2));
  zipDirectory(firefoxBuildDir, firefoxZip);

  // 2. Prepare Chrome package (uses background.service_worker)
  copyFolderSync(EXT_DIR, chromeBuildDir);
  const chromeManifest = {
    ...baseManifest,
    background: {
      service_worker: 'background.js',
    },
  };
  fs.writeFileSync(path.join(chromeBuildDir, 'manifest.json'), JSON.stringify(chromeManifest, null, 2));
  zipDirectory(chromeBuildDir, chromeZip);

  // Clean build temp directories
  fs.rmSync(firefoxBuildDir, { recursive: true, force: true });
  fs.rmSync(chromeBuildDir, { recursive: true, force: true });

  const chromeStats = fs.statSync(chromeZip);
  const firefoxStats = fs.statSync(firefoxZip);
  console.log(`✓ Chrome Web Store package created: dist/passbox-chrome.zip (${(chromeStats.size / 1024).toFixed(1)} KB)`);
  console.log(`✓ Firefox AMO package created: dist/passbox-firefox.zip (${(firefoxStats.size / 1024).toFixed(1)} KB)`);
} catch (err) {
  console.error('Packaging error:', err);
  process.exit(1);
}
