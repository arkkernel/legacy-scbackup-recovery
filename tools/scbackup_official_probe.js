#!/usr/bin/env node
"use strict";

/*
scbackup_official_probe.js

Runs the archived official Emscripten/WebAssembly recovery engine against a
small .scbackup sample and determines whether the official legacy password
actually decrypts the selected entry.

Use only with files you own or are authorized to inspect.
*/

const fs = require("fs");
const path = require("path");
const crypto = require("crypto");

function fail(message, code = 2) {
  console.error(message);
  process.exit(code);
}

function parseArgs(argv) {
  const args = {
    js: null,
    wasm: null,
    backup: null,
    entry: "Documents.sczip",
    rawPassword:
      process.env.SCBACKUP_RAW_PASSWORD ||
      "secretcalc-da3e2b044d8faa25e21e4e8b951abb09",
    expectedSize: null,
    jsonReport: null,
    quietEngine: false,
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

      case "--entry":
        args.entry = next();
        break;

      case "--raw-password":
        args.rawPassword = next();
        break;

      case "--expected-size":
        args.expectedSize = Number(next());

        if (
          !Number.isInteger(args.expectedSize) ||
          args.expectedSize < 0
        ) {
          fail("--expected-size must be a non-negative integer");
        }
        break;

      case "--json-report":
        args.jsonReport = next();
        break;

      case "--quiet-engine":
        args.quietEngine = true;
        break;

      case "--help":
      case "-h":
        console.log(`
Usage:
  node scbackup_official_probe.js \
    --js a.out.js \
    --wasm a.out.wasm \
    --backup documents-only.scbackup \
    [--entry Documents.sczip] \
    [--expected-size 22] \
    [--raw-password VALUE] \
    [--json-report report.json]

Default raw password:
  secretcalc-da3e2b044d8faa25e21e4e8b951abb09
`);
        process.exit(0);

      default:
        fail(`Unknown argument: ${token}`);
    }
  }

  for (const key of ["js", "wasm", "backup"]) {
    if (!args[key]) {
      fail(`Required argument missing: --${key}`);
    }

    args[key] = path.resolve(args[key]);

    if (!fs.existsSync(args[key])) {
      fail(`File not found: ${args[key]}`);
    }
    if (fs.lstatSync(args[key]).isSymbolicLink()) {
      fail(`Refusing symbolic-link input: ${key}`);
    }
  }

  if (args.jsonReport) {
    args.jsonReport = path.resolve(args.jsonReport);
  }

  return args;
}

function sha256(data) {
  return crypto
    .createHash("sha256")
    .update(data)
    .digest("hex");
}

const args = parseArgs(process.argv);
const engineLines = [];
let finished = false;

function finish(report, code) {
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

  process.exit(code);
}

global.Module = {
  locateFile: (requested) => {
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

    // Ignore harmless Node WebAssembly fallback messages.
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

  onRuntimeInitialized: function () {
    try {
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

      const returnValue = runUnzip(
        2,
        "test.zip",
        args.rawPassword
      );

      const rootNames = Object.keys(
        Module.FS.lookupPath("/").node.contents
      );

      let output;

      try {
        const bytes = Module.FS.readFile(
          `/${args.entry}`
        );

        output = {
          present: true,
          size: bytes.length,
          sha256: sha256(Buffer.from(bytes)),
          first_32_bytes_hex: Buffer
            .from(bytes.slice(0, 32))
            .toString("hex"),
        };
      } catch (error) {
        output = {
          present: false,
          error: String(error),
        };
      }

      const engineErrors = engineLines.filter(
        (line) =>
          /\berror\b|wrong password|crc mismatch/i.test(
            line
          )
      );

      const sizeMatches =
        args.expectedSize === null ||
        (
          output.present &&
          output.size === args.expectedSize
        );

      const success =
        output.present &&
        output.size > 0 &&
        sizeMatches &&
        engineErrors.length === 0;

      finish(
        {
          backup: args.backup,
          backup_size: archiveBytes.length,
          backup_sha256: sha256(archiveBytes),

          engine_js_sha256: sha256(
            fs.readFileSync(args.js)
          ),

          engine_wasm_sha256: sha256(
            fs.readFileSync(args.wasm)
          ),

          entry: args.entry,
          expected_size: args.expectedSize,

          password_label:
            args.rawPassword ===
            "secretcalc-da3e2b044d8faa25e21e4e8b951abb09"
              ? "official_default_scbackup"
              : "caller_supplied",

          runUnzip_return_value: returnValue,

          output,
          engine_errors: engineErrors,
          root_files: rootNames,
          success,
        },
        success ? 0 : 3
      );
    } catch (error) {
      finish(
        {
          backup: args.backup,
          success: false,

          harness_error: String(
            error && error.stack
              ? error.stack
              : error
          ),

          engine_lines: engineLines,
        },
        2
      );
    }
  },
};

try {
  let source = fs.readFileSync(
    args.js,
    "utf8"
  );

  const original =
    "var Module = typeof Module !== 'undefined' ? Module : {};";

  if (!source.includes(original)) {
    fail(
      "The supplied a.out.js does not contain the expected Emscripten Module initializer"
    );
  }

  /*
   * Force the generated Emscripten runtime to use our configured
   * global.Module object.
   */
  source = source.replace(
    original,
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
      backup: args.backup,
      success: false,

      harness_error:
        "Timed out waiting for WebAssembly initialization",

      engine_lines: engineLines,
    },
    2
  );
}, 30000);
