#!/usr/bin/env node
"use strict";

/*
 * Extract small authorized legacy backups with legally obtained official engine assets.
 * Recovered content is written to disk and is never printed. Authorized use only.
 */

const fs = require("fs");
const path = require("path");
const crypto = require("crypto");

const OFFICIAL_PASSWORD =
  process.env.SCBACKUP_RAW_PASSWORD ||
  "secretcalc-da3e2b044d8faa25e21e4e8b951abb09";

function fail(message, code = 2) {
  console.error(message);
  process.exit(code);
}

function parseArgs(argv) {
  const args = {
    js: null,
    wasm: null,
    backup: null,
    out: null,
    password: OFFICIAL_PASSWORD,
    jsonReport: null,
    quietEngine: false,
    skipNested: false,
  };

  for (let i = 2; i < argv.length; i++) {
    const token = argv[i];

    const next = () => {
      if (i + 1 >= argv.length) {
        fail(`Missing value after ${token}`);
      }

      return argv[++i];
    };

    switch (token) {
      case "--js":
        args.js = next();
        break;

      case "--wasm":
        args.wasm = next();
        break;

      case "--backup":
        args.backup = next();
        break;

      case "--out":
        args.out = next();
        break;

      case "--raw-password":
        args.password = next();
        break;

      case "--json-report":
        args.jsonReport = next();
        break;

      case "--quiet-engine":
        args.quietEngine = true;
        break;

      case "--skip-nested":
        args.skipNested = true;
        break;

      case "--help":
      case "-h":
        console.log(`Usage:
  node scbackup_official_extract.js --js a.out.js --wasm a.out.wasm \\
    --backup file.scbackup --out output-directory [--raw-password VALUE] \\
    [--json-report report.json] [--quiet-engine] [--skip-nested]`);
        process.exit(0);

      default:
        fail(`Unknown argument: ${token}`);
    }
  }

  for (const key of ["js", "wasm", "backup", "out"]) {
    if (!args[key]) {
      fail(`Required argument missing: --${key}`);
    }
  }

  args.js = path.resolve(args.js);
  args.wasm = path.resolve(args.wasm);
  args.backup = path.resolve(args.backup);
  args.out = path.resolve(args.out);

  if (args.jsonReport) {
    args.jsonReport = path.resolve(args.jsonReport);
  }

  for (const key of ["js", "wasm", "backup"]) {
    if (!fs.existsSync(args[key])) {
      fail(`File not found: ${args[key]}`);
    }
    if (fs.lstatSync(args[key]).isSymbolicLink()) {
      fail(`Refusing symbolic-link input: ${key}`);
    }
  }

  if (fs.existsSync(args.out) && fs.lstatSync(args.out).isSymbolicLink()) {
    fail("Refusing symbolic-link output directory");
  }

  return args;
}

function sha256Buffer(data) {
  return crypto
    .createHash("sha256")
    .update(data)
    .digest("hex");
}

function sha256File(filePath) {
  return new Promise((resolve, reject) => {
    const digest = crypto.createHash("sha256");
    const stream = fs.createReadStream(filePath);

    stream.on("data", chunk => digest.update(chunk));
    stream.on("error", reject);
    stream.on("end", () => resolve(digest.digest("hex")));
  });
}

function safeHostTarget(base, relativeName) {
  const baseResolved = path.resolve(base);
  const target = path.resolve(baseResolved, relativeName);

  if (
    target !== baseResolved &&
    !target.startsWith(baseResolved + path.sep)
  ) {
    throw new Error(`Unsafe output path: ${relativeName}`);
  }

  return target;
}

const args = parseArgs(process.argv);
const engineLines = [];
let finished = false;

function finish(report, exitCode) {
  if (finished) {
    return;
  }

  finished = true;

  const rendered = JSON.stringify(report, null, 2);
  console.log(rendered);

  if (args.jsonReport) {
    fs.mkdirSync(path.dirname(args.jsonReport), {
      recursive: true,
    });

    fs.writeFileSync(
      args.jsonReport,
      rendered + "\n"
    );
  }

  process.exit(exitCode);
}

function virtualPathExists(virtualPath) {
  try {
    Module.FS.stat(virtualPath);
    return true;
  } catch (_) {
    return false;
  }
}

function virtualFileInfo(virtualPath) {
  const bytes = Module.FS.readFile(virtualPath);

  const buffer = Buffer.from(
    bytes.buffer,
    bytes.byteOffset,
    bytes.byteLength
  );

  return {
    size: bytes.byteLength,
    sha256: sha256Buffer(buffer),
    first_32_bytes_hex: buffer
      .subarray(0, 32)
      .toString("hex"),
  };
}

function writeVirtualFile(virtualPath, hostPath) {
  const bytes = Module.FS.readFile(virtualPath);

  const buffer = Buffer.from(
    bytes.buffer,
    bytes.byteOffset,
    bytes.byteLength
  );

  fs.mkdirSync(path.dirname(hostPath), {
    recursive: true,
  });

  fs.writeFileSync(hostPath, buffer);

  return {
    virtual_path: virtualPath,
    host_path: hostPath,
    size: buffer.length,
    sha256: sha256Buffer(buffer),
  };
}

function walkVirtualDirectory(root, excludedTopLevel) {
  const output = [];

  function walk(current, relative) {
    const names = Module.FS
      .readdir(current)
      .filter(name => name !== "." && name !== "..");

    for (const name of names) {
      if (!relative && excludedTopLevel.has(name)) {
        continue;
      }

      const virtualPath =
        current === "/"
          ? `/${name}`
          : `${current}/${name}`;

      const relativePath =
        relative
          ? path.posix.join(relative, name)
          : name;

      const stat = Module.FS.stat(virtualPath);

      if (Module.FS.isDir(stat.mode)) {
        walk(virtualPath, relativePath);
      } else if (Module.FS.isFile(stat.mode)) {
        output.push({
          virtualPath,
          relativePath,
          size: stat.size,
        });
      }
    }
  }

  walk(root, "");
  return output;
}

global.Module = {
  locateFile: requested => {
    if (requested.endsWith(".wasm")) {
      return args.wasm;
    }

    return path.join(
      path.dirname(args.js),
      requested
    );
  },

  print: (...parts) => {
    const line = parts.join(" ");
    engineLines.push(line);

    if (!args.quietEngine) {
      console.error(`[engine] ${line}`);
    }
  },

  printErr: (...parts) => {
    const line = parts.join(" ");

    if (
      !line.includes("wasm streaming compile failed") &&
      !line.includes(
        "falling back to ArrayBuffer instantiation"
      )
    ) {
      engineLines.push(line);

      if (!args.quietEngine) {
        console.error(`[engine-error] ${line}`);
      }
    }
  },

  onRuntimeInitialized: async function () {
    const report = {
      source: args.backup,
      source_size: fs.statSync(args.backup).size,
      source_sha256: null,
      engine_js_sha256: null,
      engine_wasm_sha256: null,
      output_directory: args.out,
      outer: null,
      nested: [],
      recovered_files: [],
      engine_errors: [],
      success: false,
    };

    try {
      report.source_sha256 =
        await sha256File(args.backup);

      report.engine_js_sha256 =
        await sha256File(args.js);

      report.engine_wasm_sha256 =
        await sha256File(args.wasm);

      fs.mkdirSync(args.out, {
        recursive: true,
      });

      const outerDir = path.join(
        args.out,
        "outer"
      );

      const recoveredDir = path.join(
        args.out,
        "recovered"
      );

      fs.mkdirSync(outerDir, {
        recursive: true,
      });

      fs.mkdirSync(recoveredDir, {
        recursive: true,
      });

      const archiveBytes = fs.readFileSync(
        args.backup
      );

      Module.FS.createDataFile(
        "/",
        "test.zip",
        new Int8Array(archiveBytes),
        true,
        true,
        true
      );

      const runUnzip = Module.cwrap(
        "runUnzip",
        "number",
        ["number", "string", "string"]
      );

      const outerStart = engineLines.length;

      const outerReturn = runUnzip(
        2,
        "test.zip",
        args.password
      );

      const outerLines =
        engineLines.slice(outerStart);

      const outerErrors = outerLines.filter(
        line =>
          /\berror\b|wrong password|crc mismatch/i
            .test(line)
      );

      const expectedOuter = [
        "Documents.sczip",
        "AppSupport.sczip",
        "AExportedData.json",
      ];

      const outerFiles = [];

      for (const name of expectedOuter) {
        const virtualPath = `/${name}`;

        if (!virtualPathExists(virtualPath)) {
          throw new Error(
            `Expected outer entry was not created: ${name}`
          );
        }

        const info =
          virtualFileInfo(virtualPath);

        if (info.size === 0) {
          throw new Error(
            `Outer entry ${name} is zero bytes`
          );
        }

        const written = writeVirtualFile(
          virtualPath,
          safeHostTarget(outerDir, name)
        );

        outerFiles.push({
          name,
          ...info,
          saved_to: written.host_path,
        });
      }

      report.outer = {
        runUnzip_return_value: outerReturn,
        engine_lines: outerLines,
        engine_errors: outerErrors,
        files: outerFiles,
        success: outerErrors.length === 0,
      };

      if (!report.outer.success) {
        throw new Error(
          `Outer extraction failed: ${outerErrors.join("; ")}`
        );
      }

      if (!args.skipNested) {
        for (
          const archiveName of [
            "Documents.sczip",
            "AppSupport.sczip",
          ]
        ) {
          const nestedStart =
            engineLines.length;

          const nestedReturn = runUnzip(
            2,
            archiveName,
            null
          );

          const nestedLines =
            engineLines.slice(nestedStart);

          const nestedErrors =
            nestedLines.filter(
              line =>
                /\berror\b|wrong password|crc mismatch/i
                  .test(line)
            );

          report.nested.push({
            archive: archiveName,
            runUnzip_return_value:
              nestedReturn,
            engine_lines: nestedLines,
            engine_errors: nestedErrors,
            success:
              nestedErrors.length === 0,
          });
        }

        const excluded = new Set([
          "tmp",
          "home",
          "dev",
          "proc",
          "test.zip",
          "Documents.sczip",
          "AppSupport.sczip",
          "AExportedData.json",
        ]);

        const recoveredVirtualFiles =
          walkVirtualDirectory(
            "/",
            excluded
          );

        for (
          const item of recoveredVirtualFiles
        ) {
          const hostPath = safeHostTarget(
            recoveredDir,
            item.relativePath
          );

          const written = writeVirtualFile(
            item.virtualPath,
            hostPath
          );

          report.recovered_files.push({
            relative_path:
              item.relativePath,
            ...written,
          });
        }
      }

      report.engine_errors =
        engineLines.filter(
          line =>
            /\berror\b|wrong password|crc mismatch/i
              .test(line)
        );

      report.success =
        report.outer.success &&
        report.engine_errors.length === 0;

      finish(
        report,
        report.success ? 0 : 3
      );
    } catch (error) {
      report.engine_errors =
        engineLines.filter(
          line =>
            /\berror\b|wrong password|crc mismatch/i
              .test(line)
        );

      report.failure = String(
        error && error.stack
          ? error.stack
          : error
      );

      finish(report, 2);
    }
  },
};

try {
  let source = fs.readFileSync(
    args.js,
    "utf8"
  );

  const initializer =
    "var Module = typeof Module !== 'undefined' ? Module : {};";

  if (!source.includes(initializer)) {
    fail(
      "Unexpected a.out.js Emscripten initializer"
    );
  }

  source = source.replace(
    initializer,
    "var Module = global.Module || {};"
  );

  const wrapper = new Function(
    "require",
    "process",
    "__dirname",
    "module",
    "exports",
    "global",
    source
  );

  const localModule = {
    exports: {},
  };

  wrapper(
    require,
    process,
    path.dirname(args.js),
    localModule,
    localModule.exports,
    global
  );
} catch (error) {
  fail(
    `Could not start archived engine: ${
      error.stack || error
    }`
  );
}

setTimeout(() => {
  finish(
    {
      source: args.backup,
      success: false,
      failure:
        "Timed out waiting for WebAssembly initialization",
      engine_lines: engineLines,
    },
    2
  );
}, 120000);
