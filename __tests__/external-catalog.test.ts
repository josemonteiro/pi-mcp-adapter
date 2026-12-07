import { describe, expect, it, vi } from "vitest";

vi.mock("@earendil-works/pi-coding-agent", () => ({
	copyToClipboard: vi.fn(),
	DynamicBorder: class {
		constructor(private readonly color: (text: string) => string) {}
		render(width: number): string[] {
			return [this.color("─".repeat(Math.max(0, width)))];
		}
		invalidate(): void {}
	},
}));

import { createMcpPanel } from "../mcp-panel.ts";
import type { McpExternalCatalogEntry, McpPanelCallbacks } from "../types.ts";

const entries: McpExternalCatalogEntry[] = [
	{
		id: "calendar",
		name: "Calendar",
		description: "Calendar events",
		status: "connected",
		tools: [{ name: "list_events", description: "List events", readOnly: true }],
		canAuthenticate: true,
	},
	{
		id: "issues",
		name: "Issue Tracker",
		status: "disconnected",
		tools: [{ name: "list_issues", description: "List issues", readOnly: true }],
		canAuthenticate: true,
	},
];

function callbacks(overrides: Partial<McpPanelCallbacks> = {}): McpPanelCallbacks {
	return {
		reconnect: vi.fn(async () => true),
		canAuthenticate: () => false,
		authenticate: vi.fn(async () => ({ ok: true })),
		getConnectionStatus: () => "idle",
		refreshCacheAfterReconnect: () => null,
		externalCatalogs: [{ id: "gateway", title: "Gateway connectors", entries }],
		...overrides,
	};
}

function render(panel: ReturnType<typeof createMcpPanel>): string {
	return panel.render(110).join("\n").replace(/\x1b\[[0-9;]*m/g, "");
}

describe("external MCP catalogs", () => {
	it("renders connectors, auth state, and expands tools", () => {
		const panel = createMcpPanel(
			{ mcpServers: {} },
			null,
			new Map(),
			callbacks(),
			{ requestRender() {} },
			() => {},
		);

		const initial = render(panel);
		expect(initial).toContain("Gateway connectors");
		expect(initial).toContain("Calendar");
		expect(initial).toContain("Issue Tracker");
		expect(initial).toContain("needs auth");

		panel.handleInput("\r");
		const expanded = render(panel);
		expect(expanded).toContain("list_events");
		expect(expanded).toContain("List events");
		panel.dispose();
	});

	it("updates the selected connector after an auth action", async () => {
		const authenticateExternal = vi.fn(async () => ({
			ok: true,
			entries: entries.map((entry) => entry.id === "issues" ? { ...entry, status: "connected" as const } : entry),
		}));
		const panel = createMcpPanel(
			{ mcpServers: {} },
			null,
			new Map(),
			callbacks({ authenticateExternal }),
			{ requestRender() {} },
			() => {},
		);
		panel.handleInput("\u001b[B");
		panel.handleInput("\x01");
		await vi.waitFor(() => expect(authenticateExternal).toHaveBeenCalledWith("gateway", "issues", expect.any(AbortSignal)));
		await vi.waitFor(() => expect(render(panel)).toContain("connected"));
		panel.dispose();
	});

	it("never saves external connectors as direct-tool changes", () => {
		let result: unknown;
		const panel = createMcpPanel(
			{ mcpServers: {} },
			null,
			new Map(),
			callbacks(),
			{ requestRender() {} },
			(value) => {
				result = value;
			},
		);
		panel.handleInput(" ");
		panel.handleInput("\x13");
		expect(result).toMatchObject({ cancelled: false, changes: new Map(), disabledChanges: new Map() });
		panel.dispose();
	});
});
