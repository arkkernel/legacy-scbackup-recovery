#!/usr/bin/env node
"use strict";

/*
 * Use the legally obtained official engine with disk-backed NODEFS for authorized recovery.
 * This path avoids loading the backup into a contiguous JavaScript array. Authorized use only.
 */

const fs = require("fs");
const path = require("path");

const DEFAULT_PASSWORD =
  process.env.SCBACKUP_RAW_PASSWORD ||
  "secretcalc-da3e2b044d8faa25e21e4e8b951abb09";

function usage(code = 2) {
  const output = code === 0 ? console.log : console.error;
  output(`Usage:
  node scbackup_stream_extract.js \\
    --js a.out.js \\
    --wasm a.out.wasm \\
    --backup file.scbackup \\
    --out recovered-folder \\
    [--raw-password VALUE] [--outer-only] [--quiet]`);

  process.exit(code);
}

function getArgs() {
  const result = {
    js: null,
    wasm: null,
    backup: null,
    out: null,
    password: DEFAULT_PASSWORD,
    outerOnly: false,
    quiet: false,
  };

  const argv = process.argv.slice(2);

  for (let i = 0; i < argv.length; i++) {
    switch (argv[i]) {
      case "--help":
      case "-h":
        usage(0);
        break;
      case "--js":
        result.js = argv[++i];
        break;

      case "--wasm":
        result.wasm = argv[++i];
        break;

      case "--backup":
        result.backup = argv[++i];
        break;

      case "--out":
        result.out = argv[++i];
        break;

      case "--raw-password":
        result.password = argv[++i];
        break;

      case "--outer-only":
        result.outerOnly = true;
        break;

      case "--quiet":
        result.quiet = true;
        break;

      default:
        usage();
    }
  }

  if (
    !result.js ||
    !result.wasm ||
    !result.backup ||
    !result.out
  ) {
    usage();
  }

  for (const key of ["js", "wasm", "backup", "out"]) {
    result[key] = path.resolve(result[key]);
  }

  for (const key of ["js", "wasm", "backup"]) {
    if (!fs.existsSync(result[key])) {
      console.error(`File not found: ${result[key]}`);
      process.exit(2);
    }
    if (fs.lstatSync(result[key]).isSymbolicLink()) {
      console.error(`Refusing symbolic-link input: ${key}`);
      process.exit(2);
    }
  }

  if (fs.existsSync(result.out) && fs.lstatSync(result.out).isSymbolicLink()) {
    console.error("Refusing symbolic-link output directory");
    process.exit(2);
  }

  return result;
}

const args = getArgs();
const engineLines = [];
let finished = false;

function end(report, code) {
  if (finished) {
    return;
  }

  finished = true;
  console.log(JSON.stringify(report, null, 2));
  process.exit(code);
}

function hostInfo(file) {
  return {
    present: fs.existsSync(file),
    size: fs.existsSync(file)
      ? fs.statSync(file).size
      : null,
  };
}

global.Module = {
  locateFile(name) {
    return name.endsWith(".wasm")
      ? args.wasm
      : path.join(path.dirname(args.js), name);
  },

  print(...parts) {
    const line = parts.join(" ");
    engineLines.push(line);

    if (!args.quiet) {
      console.error(`[engine] ${line}`);
    }
  },

  printErr(...parts) {
    const line = parts.join(" ");

    if (
      line.includes("wasm streaming compile failed") ||
      line.includes(
        "falling back to ArrayBuffer instantiation"
      )
    ) {
      return;
    }

    engineLines.push(line);

    if (!args.quiet) {
      console.error(`[engine-error] ${line}`);
    }
  },

  onRuntimeInitialized() {
    const report = {
      backup: args.backup,
      backup_size: fs.statSync(args.backup).size,
      output: args.out,
      outer: null,
      nested: [],
      success: false,
    };

    try {
      const outerHost = path.join(args.out, "outer");
      const recoveredHost = path.join(
        args.out,
        "recovered"
      );

      fs.mkdirSync(outerHost, {
        recursive: true,
      });

      fs.mkdirSync(recoveredHost, {
        recursive: true,
      });

      /*
       * Mount the real source directory and output directory
       * through NODEFS. The archived Minizip engine now streams
       * directly from and to disk instead of MEMFS.
       */
      Module.FS.mkdir("/source");

      Module.FS.mount(
        Module.FS.filesystems.NODEFS,
        {
          root: path.dirname(args.backup),
        },
        "/source"
      );

      Module.FS.mkdir("/hostout");

      Module.FS.mount(
        Module.FS.filesystems.NODEFS,
        {
          root: args.out,
        },
        "/hostout"
      );

      const runUnzip = Module.cwrap(
        "runUnzip",
        "number",
        ["number", "string", "string"]
      );

      /*
       * Decrypt the outer .scbackup directly into:
       *
       * output/outer/
       */
      Module.FS.chdir("/hostout/outer");

      const outerStart = engineLines.length;

      const outerReturn = runUnzip(
        2,
        `/source/${path.basename(args.backup)}`,
        args.password
      );

      const outerLog =
        engineLines.slice(outerStart);

      const outerErrors = outerLog.filter(
        line =>
          /error|wrong password|crc mismatch|invalid array/i
            .test(line)
      );

      const names = [
        "Documents.sczip",
        "AppSupport.sczip",
        "AExportedData.json",
      ];

      const files = Object.fromEntries(
        names.map(name => [
          name,
          hostInfo(path.join(outerHost, name)),
        ])
      );

      report.outer = {
        return_value: outerReturn,
        errors: outerErrors,
        files,
        success:
          outerErrors.length === 0 &&
          Object.values(files).every(
            item =>
              item.present &&
              item.size > 0
          ),
      };

      if (!report.outer.success) {
        throw new Error(
          "Outer extraction failed or produced incomplete files"
        );
      }

      /*
       * Extract the two unencrypted nested archives directly
       * into:
       *
       * output/recovered/
       */
      if (!args.outerOnly) {
        Module.FS.chdir("/hostout/recovered");

        for (
          const name of [
            "Documents.sczip",
            "AppSupport.sczip",
          ]
        ) {
          const start = engineLines.length;

          const returnValue = runUnzip(
            2,
            `/hostout/outer/${name}`,
            null
          );

          const log =
            engineLines.slice(start);

          const errors = log.filter(
            line =>
              /error|wrong password|crc mismatch|invalid array/i
                .test(line)
          );

          report.nested.push({
            archive: name,
            return_value: returnValue,
            errors,
            success: errors.length === 0,
          });
        }
      }

      report.success =
        report.outer.success &&
        report.nested.every(
          item => item.success
        );

      end(
        report,
        report.success ? 0 : 3
      );
    } catch (error) {
      report.failure = String(
        error && error.stack
          ? error.stack
          : error
      );

      report.engine_tail =
        engineLines.slice(-20);

      end(report, 2);
    }
  },
};

try {
  let source = fs.readFileSync(
    args.js,
    "utf8"
  );

  const marker =
    "var Module = typeof Module !== 'undefined' ? Module : {};";

  if (!source.includes(marker)) {
    throw new Error(
      "Unexpected Emscripten Module initializer in a.out.js"
    );
  }

  source = source.replace(
    marker,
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
  console.error(error.stack || error);
  process.exit(2);
}

setTimeout(() => {
  end(
    {
      backup: args.backup,
      success: false,
      failure:
        "Timed out waiting for WebAssembly initialization",
      engine_tail:
        engineLines.slice(-20),
    },
    2
  );
}, 120000);
