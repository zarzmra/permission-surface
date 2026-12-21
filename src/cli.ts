#!/usr/bin/env node
import { Command } from "commander";
import {
  TOOL_NAME,
  VERSION,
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
    .option("--severity <level>", "minimum severity: low, medium, high, or critical")
    .option("--no-secrets", "skip the Secretlint secret scan")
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
          console.error(err instanceof Error ? err.message : String(err));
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
  return program;
}

const entry = process.argv[1] ?? "";
if (entry.endsWith("cli.js") || entry.endsWith("cli.ts")) {
  await createProgram().parseAsync(process.argv);
}
