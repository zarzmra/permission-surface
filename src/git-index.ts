import { readFile } from "node:fs/promises";
import path from "node:path";

/**
 * Paths in the Git index of `root`, read from the file itself: running git in
 * an untrusted repository can execute commands from its configuration.
 *
 * Empty when `root` is not the top of a repository, or the index cannot be
 * read. A tracked file that .gitignore hides is then missed; see
 * docs/GITIGNORE.md.
 */
export async function trackedFiles(root: string): Promise<Set<string>> {
  try {
    return parseIndex(await readFile(path.join(root, ".git", "index")));
  } catch {
    return new Set();
  }
}

/** gitformat-index(5), versions 2 to 4. */
export function parseIndex(data: Buffer): Set<string> {
  const files = new Set<string>();
  if (data.toString("latin1", 0, 4) !== "DIRC") return files;
  const version = data.readUInt32BE(4);
  if (version < 2 || version > 4) return files;
  const count = data.readUInt32BE(8);
  let at = 12;
  let previous: Buffer = Buffer.alloc(0);
  for (let n = 0; n < count; n++) {
    const start = at;
    // 40 bytes of stat data, a 20-byte object id and 2 bytes of flags.
    const extended = (data.readUInt16BE(at + 60) & 0x4000) !== 0;
    at += extended ? 64 : 62;
    let name: Buffer;
    if (version === 4) {
      // The bytes to drop from the previous name, then what to add.
      let byte = data.readUInt8(at++);
      let drop = byte & 0x7f;
      while (byte & 0x80) {
        byte = data.readUInt8(at++);
        drop = (drop + 1) * 128 + (byte & 0x7f);
      }
      const end = data.indexOf(0, at);
      if (end < 0) break;
      name = Buffer.concat([
        previous.subarray(0, Math.max(0, previous.length - drop)),
        data.subarray(at, end),
      ]);
      at = end + 1;
    } else {
      const end = data.indexOf(0, at);
      if (end < 0) break;
      name = data.subarray(at, end);
      // Padded with 1 to 8 NUL bytes to a multiple of 8.
      at = start + ((end - start + 8) & ~7);
    }
    files.add(name.toString("utf8"));
    previous = name;
  }
  return files;
}
