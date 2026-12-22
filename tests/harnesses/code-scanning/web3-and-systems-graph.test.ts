import { describe, expect, test } from "bun:test";
import { mkdtemp, mkdir, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { inventory } from "../../../src/harnesses/code-scanning/project";
import { buildSourceGraph } from "../../../src/harnesses/code-scanning/source-graph";
import { sourcePriority } from "../../../src/harnesses/code-scanning/coverage";

describe("web3 and systems source indexing", () => {
  test("inventory includes smart contract extensions and source-graph links Solidity and Rust modules", async () => {
    const dir = await mkdtemp(join(tmpdir(), "openhack-web3-"));
    try {
      await mkdir(join(dir, "contracts"), { recursive: true });
      await mkdir(join(dir, "src", "consensus"), { recursive: true });
      await writeFile(join(dir, "contracts", "Vault.sol"), 'pragma solidity ^0.8.24;\nimport {Lib} from "./Lib.sol";\ncontract Vault {}\n');
      await writeFile(join(dir, "contracts", "Lib.sol"), "pragma solidity ^0.8.24;\nlibrary Lib {}\n");
      await writeFile(join(dir, "contracts", "Token.vy"), "# @version ^0.4.0\n");
      await writeFile(join(dir, "contracts", "Coin.move"), "module 0x1::coin {}\n");
      await writeFile(join(dir, "contracts", "Bridge.cairo"), "mod bridge {}\n");
      await writeFile(join(dir, "src", "lib.rs"), "mod consensus;\nuse crate::consensus::engine::run;\n");
      await writeFile(join(dir, "src", "consensus", "mod.rs"), "pub mod engine;\n");
      await writeFile(join(dir, "src", "consensus", "engine.rs"), "pub fn run() {}\n");

      const project = await inventory(dir);
      expect(project.files.has("contracts/Vault.sol")).toBe(true);
      expect(project.files.has("contracts/Token.vy")).toBe(true);
      expect(project.files.has("contracts/Coin.move")).toBe(true);
      expect(project.files.has("contracts/Bridge.cairo")).toBe(true);

      const graph = buildSourceGraph(project);
      const vaultNeighbors = graph.neighbors("contracts/Vault.sol");
      expect("edges" in vaultNeighbors && (vaultNeighbors.edges?.some(e => e.kind === "imports" && e.file === "contracts/Lib.sol") ?? false)).toBe(true);

      const rustNeighbors = graph.neighbors("src/lib.rs");
      expect("edges" in rustNeighbors && (rustNeighbors.edges?.some(e => e.kind === "imports" && e.file === "src/consensus/mod.rs") ?? false)).toBe(true);
      expect("edges" in rustNeighbors && (rustNeighbors.edges?.some(e => e.kind === "imports" && e.file === "src/consensus/engine.rs") ?? false)).toBe(true);
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });

  test("sourcePriority ranks Web3/systems manifests and core dirs ahead of tests and benches", () => {
    expect(sourcePriority("foundry.toml")).toBe(0);
    expect(sourcePriority("Anchor.toml")).toBe(0);
    expect(sourcePriority("contracts/Vault.sol")).toBe(1);
    expect(sourcePriority("pallets/omnipool/src/lib.rs")).toBe(1);
    expect(sourcePriority("evmrpc/tx.go")).toBe(1);
    expect(sourcePriority("contracts/Vault.t.sol")).toBe(3);
    expect(sourcePriority("evmrpc/tx_test.go")).toBe(3);
    expect(sourcePriority("benches/throughput.rs")).toBe(3);
  });
});
