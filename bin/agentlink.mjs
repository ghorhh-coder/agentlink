#!/usr/bin/env node
// Lock stdout before loading any module that might emit stray console output in bridge mode.
if (process.argv[2] === "bridge") {
  const writeStderr = (...args) => {
    const text = args
      .map((a) => (a instanceof Error ? (a.stack ?? a.message) : typeof a === "string" ? a : String(a)))
      .join(" ");
    process.stderr.write(`${text}\n`);
  };
  console.log = writeStderr;
  console.info = writeStderr;
  console.debug = writeStderr;
  console.warn = writeStderr;
}

const { runCli } = await import("../dist/cli.js");
const code = await runCli(process.argv.slice(2));
process.exitCode = code;
