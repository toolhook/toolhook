#!/usr/bin/env node
// Pure zero-dependency ESM stager for the ToolHook wrapper package and 5 native platform packages.
// Supports:
//   node scripts/stage-npm-packages.mjs --dist-dir dist --out-dir npm-stage
//   node scripts/stage-npm-packages.mjs --placeholder --version 0.0.1 --out-dir npm-stage-placeholder
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, "..");

function parseArgs(argv) {
  const opts = {
    distDir: null,
    outDir: path.join(repoRoot, "npm-stage"),
    placeholder: false,
    version: null,
  };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--dist-dir") {
      opts.distDir = argv[++i];
    } else if (arg === "--out-dir") {
      opts.outDir = argv[++i];
    } else if (arg === "--version") {
      opts.version = argv[++i];
    } else if (arg === "--placeholder") {
      opts.placeholder = true;
    } else {
      throw new Error(`Unknown flag: ${arg}`);
    }
  }
  return opts;
}

function copyDocIfExists(src, dst) {
  if (fs.existsSync(src)) {
    fs.copyFileSync(src, dst);
  }
}

function main() {
  const opts = parseArgs(process.argv.slice(2));
  const manifestPath = path.join(repoRoot, "packages", "npm", "platforms-manifest.json");
  const wrapperPkgPath = path.join(repoRoot, "packages", "npm", "toolhook", "package.json");
  const manifest = JSON.parse(fs.readFileSync(manifestPath, "utf8"));
  const wrapperPkg = JSON.parse(fs.readFileSync(wrapperPkgPath, "utf8"));
  const version = opts.version || manifest.version;

  if (!opts.placeholder && !opts.distDir) {
    throw new Error("Pass --dist-dir <dir> with compiled binaries or --placeholder for initial name reservation.");
  }

  const outDir = path.resolve(opts.outDir);
  fs.rmSync(outDir, { recursive: true, force: true });
  fs.mkdirSync(path.join(outDir, "platforms"), { recursive: true });
  fs.mkdirSync(path.join(outDir, "toolhook", "bin"), { recursive: true });

  const optionalDeps = {};

  for (const p of manifest.platforms) {
    const slug = p.package.replace(/^@toolhook\//, "");
    const pkgDir = path.join(outDir, "platforms", slug);
    const binDir = path.join(pkgDir, "bin");
    fs.mkdirSync(binDir, { recursive: true });

    const targetBin = path.join(binDir, p.bin);
    if (opts.placeholder) {
      fs.writeFileSync(
        targetBin,
        `#!/bin/sh\necho "${p.package} placeholder v${version} — install a tagged release."\nexit 1\n`,
        "utf8",
      );
      fs.chmodSync(targetBin, 0o755);
    } else {
      const ext = p.bin.endsWith(".exe") ? ".exe" : "";
      const assetName = p.os === "linux"
        ? `toolhook-${p.os}-${p.cpu}-musl${ext}`
        : `toolhook-${p.os}-${p.cpu}${ext}`;
      const srcBin = path.join(path.resolve(opts.distDir), assetName);
      if (!fs.existsSync(srcBin)) {
        throw new Error(`Missing compiled binary artifact: ${srcBin}`);
      }
      fs.copyFileSync(srcBin, targetBin);
      if (!p.bin.endsWith(".exe")) {
        fs.chmodSync(targetBin, 0o755);
      }
    }

    const platformPkg = {
      name: p.package,
      version,
      description: `Prebuilt ToolHook Local Edge binary for ${p.os}-${p.cpu} (Apache-2.0, zero postinstall scripts).`,
      author: "ToolHook <team@toolhook.dev> (https://toolhook.dev)",
      bugs: {
        url: "https://github.com/toolhook/toolhook/issues",
      },
      license: "Apache-2.0",
      homepage: "https://toolhook.dev",
      repository: {
        type: "git",
        url: "git+https://github.com/toolhook/toolhook.git",
      },
      os: [p.os],
      cpu: [p.cpu],
      preferUnplugged: true,
      files: [`bin/${p.bin}`, "LICENSE", "NOTICE", "README.md"],
    };

    fs.writeFileSync(path.join(pkgDir, "package.json"), `${JSON.stringify(platformPkg, null, 2)}\n`, "utf8");
    fs.writeFileSync(
      path.join(pkgDir, "README.md"),
      `# ${p.package}\n\nPlatform-specific binary package for \`toolhook\` (${p.os}-${p.cpu}). Install \`toolhook\` instead of installing this package directly.\n`,
      "utf8",
    );
    copyDocIfExists(path.join(repoRoot, "LICENSE"), path.join(pkgDir, "LICENSE"));
    copyDocIfExists(path.join(repoRoot, "NOTICE"), path.join(pkgDir, "NOTICE"));
    optionalDeps[p.package] = version;
  }

  // Stage wrapper package `toolhook`
  const stagedWrapper = {
    ...wrapperPkg,
    version,
    optionalDependencies: optionalDeps,
  };
  const wrapperDir = path.join(outDir, "toolhook");
  fs.writeFileSync(path.join(wrapperDir, "package.json"), `${JSON.stringify(stagedWrapper, null, 2)}\n`, "utf8");
  const dstEntry = path.join(wrapperDir, "bin", "toolhook.js");
  fs.copyFileSync(path.join(repoRoot, "bin", "toolhook.js"), dstEntry);
  fs.chmodSync(dstEntry, 0o755);
  for (const doc of ["LICENSE", "NOTICE", "TRADEMARK.md", "README.md"]) {
    copyDocIfExists(path.join(repoRoot, doc), path.join(wrapperDir, doc));
  }

  console.log(
    `Staged ${manifest.platforms.length} platform packages + wrapper 'toolhook@${version}' into ${outDir}` +
      (opts.placeholder ? " (placeholder mode)" : ""),
  );
}

main();
