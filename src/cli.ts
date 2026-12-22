#!/usr/bin/env node
import { realpathSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { Command, CommanderError } from "commander";
import {
  TOOL_NAME,
  VERSION,
  display,
  exitCodeFor,
  explain,
  formatTerminal,
  scan,
  type Severity,
} from "./index.js";

export function createProgram(): Command {
  const program = new Command();
  program
    .name(TOOL_NAME)
    .description("Audit AI agent configurations, MCP permissions, and exposed secrets locally.")
    .version(VERSION);
  program
    .command("scan")
    .description("Scan a project directory (read-only). Defaults to the current directory.")
    .argument("[path]", "directory to scan", ".")
    .option("--format <format>", "output format: terminal or json", "terminal")
    .option(
      "--severity <level>",
      "display only findings at or above: low, medium, high, or critical (exit code still reflects all findings)",
    )
    .option(
      "--no-secrets",
      "skip the secret scan (the output then reports the secret scan as disabled)",
    )
    .action(
      async (target: string, opts: { format: string; severity?: string; secrets: boolean }) => {
        if (opts.format !== "terminal" && opts.format !== "json") {
          console.error(`Invalid --format "${opts.format}". Use terminal or json.`);
          process.exitCode = 2;
          return;
        }
        const levels = ["low", "medium", "high", "critical"];
        if (opts.severity && !levels.includes(opts.severity)) {
          console.error(
            `Invalid --severity "${opts.severity}". Use low, medium, high, or critical.`,
          );
          process.exitCode = 2;
          return;
        }
        try {
          const result = await scan(target, {
            ...(opts.severity ? { severity: opts.severity as Severity } : {}),
            secrets: opts.secrets,
          });
          if (opts.format === "json") console.log(JSON.stringify(result, null, 2));
          else
            console.log(
              formatTerminal(result, process.stdout.isTTY === true && !process.env["NO_COLOR"]),
            );
          process.exitCode = exitCodeFor(result);
        } catch (err) {
          console.error(display(err instanceof Error ? err.message : String(err)));
          process.exitCode = 2;
        }
      },
    );
  program
    .command("explain")
    .description("Explain a rule id, for example AG001.")
    .argument("<id>", "rule id")
    .action((id: string) => {
      const info = explain(id);
      if (!info) {
        console.error(`Unknown rule id "${id}". Rules run from AG001 to AG010.`);
        process.exitCode = 2;
        return;
      }
      console.log(
        `${info.id}  ${info.title} (${info.severity})\n\n${info.description}\n\nRemediation:\n${info.remediation}`,
      );
    });
  // Usage errors must surface as exit 2, not Commander's default 1 (which
  // means "high/critical findings or incomplete analysis" for this tool).
  program.exitOverride();
  for (const sub of program.commands) sub.exitOverride();
  return program;
}

export async function main(argv: string[] = process.argv): Promise<number> {
  const program = createProgram();
  if (argv.length <= 2) {
    console.error(program.helpInformation());
    return 2;
  }
  try {
    await program.parseAsync(argv);
    return typeof process.exitCode === "number" ? process.exitCode : 0;
  } catch (err) {
    if (err instanceof CommanderError) {
      // --help / --version exit 0; every usage error exits 2.
      return err.exitCode === 0 ? 0 : 2;
    }
    console.error(display(err instanceof Error ? err.message : String(err)));
    return 2;
  }
}

/**
 * True when this module is the process entrypoint, including when invoked
 * through the installed bin symlink (whose name is the command name, not
 * cli.js). Comparing realpaths handles both cases.
 */
function isEntrypoint(): boolean {
  const entry = process.argv[1];
  if (!entry) return false;
  try {
    return realpathSync(entry) === realpathSync(fileURLToPath(import.meta.url));
  } catch {
    return false;
  }
}

if (isEntrypoint()) {
  process.exitCode = await main();
}
