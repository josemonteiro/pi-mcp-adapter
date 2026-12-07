import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { refreshServerCatalog } from "../init.ts";
import { rankToolMatches } from "../search-ranking.ts";
import type { McpExtensionState } from "../state.ts";

const previousAgentDir = process.env.PI_CODING_AGENT_DIR;

function connection(tools: Array<{ name: string; description?: string; inputSchema?: unknown }>) {
	return {
		status: "connected" as const,
		tools,
		resources: [],
		prompts: [],
		promptDiscoveryFailed: false,
		resourceDiscoveryFailed: false,
		definition: { url: "https://example.com/mcp" },
	};
}

function stateWith(manager: Record<string, unknown>, onSessionMetadata?: (name: string, entry: unknown) => void) {
	const state = {
		owner: {
			signal: new AbortController().signal,
			throwIfInactive: vi.fn(),
		},
		manager,
		config: { mcpServers: { gateway: { url: "https://example.com/mcp" } } },
		toolMetadata: new Map(),
		directToolCounts: new Map(),
		resourceCounts: new Map(),
		promptMetadata: new Map(),
		promptMetadataLive: new Set(),
		serverInstructions: new Map(),
		sessionMetadata: new Map(),
		onSessionMetadata,
	} as unknown as McpExtensionState;
	return state;
}

describe("search priority", () => {
	it("breaks equal-score ties with the configured server priority", () => {
		const tool = { name: "search", originalName: "search", description: "Search things", inputSchema: {} };
		const state = {
			config: { mcpServers: { local: { url: "https://local.example.com" }, gateway: { url: "https://gateway.example.com" } } },
			toolMetadata: new Map([
				["local", [tool]],
				["gateway", [tool]],
			]),
			manager: { getConnection: () => undefined },
			failureTracker: new Map(),
			failureMessages: new Map(),
			serverPriority: (name: string) => name === "gateway" ? 1 : 0,
		} as unknown as McpExtensionState;

		expect(rankToolMatches(state, "search").map((match) => match.server)).toEqual(["gateway", "local"]);
	});
});

describe("refreshServerCatalog", () => {
	let tempDir: string;

	beforeEach(() => {
		tempDir = mkdtempSync(join(tmpdir(), "pi-mcp-refresh-"));
		process.env.PI_CODING_AGENT_DIR = tempDir;
	});

	afterEach(() => {
		if (previousAgentDir === undefined) delete process.env.PI_CODING_AGENT_DIR;
		else process.env.PI_CODING_AGENT_DIR = previousAgentDir;
		rmSync(tempDir, { recursive: true, force: true });
	});

	it("connects a disconnected lazy server only for the refresh and closes it afterwards", async () => {
		const conn = connection([{ name: "alpha", description: "A", inputSchema: { type: "object" } }]);
		const manager = {
			getConnection: vi.fn(() => undefined),
			connect: vi.fn(async () => conn),
			close: vi.fn(async () => {}),
			refreshTools: vi.fn(),
		};
		const observed: Array<{ name: string; entry: { tools: unknown[] } }> = [];
		const state = stateWith(manager, (name, entry) => observed.push({ name, entry: entry as { tools: unknown[] } }));

		const entry = await refreshServerCatalog(state, "gateway");

		expect(entry?.tools.map((tool) => tool.name)).toEqual(["alpha"]);
		expect(manager.connect).toHaveBeenCalledWith("gateway", { url: "https://example.com/mcp" }, state.owner.signal);
		expect(manager.close).toHaveBeenCalledWith("gateway");
		expect(observed).toHaveLength(1);
		expect(observed[0]?.name).toBe("gateway");
	});

	it("refreshes a connected server in place and does not close it", async () => {
		const conn = connection([{ name: "alpha" }]);
		const manager = {
			getConnection: vi.fn(() => conn),
			connect: vi.fn(),
			close: vi.fn(),
			refreshTools: vi.fn(async () => "updated"),
		};
		const state = stateWith(manager);

		await refreshServerCatalog(state, "gateway");

		expect(manager.refreshTools).toHaveBeenCalledWith("gateway", conn, state.owner.signal);
		expect(manager.connect).not.toHaveBeenCalled();
		expect(manager.close).not.toHaveBeenCalled();
	});

	it("shares one in-flight refresh for concurrent callers", async () => {
		let release!: () => void;
		const gate = new Promise<void>((resolve) => {
			release = resolve;
		});
		const conn = connection([{ name: "alpha" }]);
		const manager = {
			getConnection: vi.fn(() => conn),
			connect: vi.fn(),
			close: vi.fn(),
			refreshTools: vi.fn(async () => {
				await gate;
				return "updated";
			}),
		};
		const state = stateWith(manager);

		const first = refreshServerCatalog(state, "gateway");
		const second = refreshServerCatalog(state, "gateway");
		release();
		await Promise.all([first, second]);

		expect(manager.refreshTools).toHaveBeenCalledTimes(1);
	});
});
