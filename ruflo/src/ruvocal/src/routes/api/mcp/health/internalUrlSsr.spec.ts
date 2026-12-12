/**
 * Request-supplied MCP URLs must not cause the chat server to open a connection
 * to a non-public address, and must not return that peer's bytes.
 *
 * Operator-configured MCP_SERVERS (127.0.0.1:18924 in the test env) may still
 * be contacted. These cases fail while user-supplied loopback, single-label,
 * host.docker.internal, and dotted names that resolve to loopback are fetched.
 */
import http from "node:http";
import fs from "node:fs";
import net from "node:net";
import { execFileSync } from "node:child_process";
import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest";
import { ObjectId } from "mongodb";
import { POST } from "./+server";
import { GET as fetchUrl } from "../../fetch-url/+server";
import { handleRequest } from "$lib/server/hooks/handle";
import { ready as dbReady } from "$lib/server/database";
import { resetMcpToolsCache } from "$lib/server/mcp/tools";
import { drainPool } from "$lib/server/mcp/clientPool";
import { runMcpFlow } from "$lib/server/textGeneration/mcp/runMcpFlow";
import { config } from "$lib/server/config";

const PRIVATE_MARKER = "private-ssrf-marker";
const HOSTS_LINE = "127.0.0.1 mcp-bridge host.docker.internal ssrf.example # ruflo-ssrf-test";
const CONFIGURED_PORT = 18924;
const OPENAI_PORT = 18923;

type Probe = {
	port: number;
	tcp: () => number;
	bodies: () => string[];
	close: () => Promise<void>;
};

function listen(host: string, port = 0, status = 500, body = PRIVATE_MARKER): Promise<Probe> {
	const bodies: string[] = [];
	let tcp = 0;
	const server = http.createServer((req, res) => {
		const chunks: Buffer[] = [];
		req.on("data", (chunk) => chunks.push(chunk as Buffer));
		req.on("end", () => {
			bodies.push(Buffer.concat(chunks).toString("utf8"));
			res.writeHead(status, { "content-type": "text/plain" });
			res.end(body);
		});
	});
	server.on("connection", () => {
		tcp += 1;
	});
	return new Promise((resolve, reject) => {
		server.once("error", reject);
		server.listen(port, host, () => {
			const address = server.address();
			if (!address || typeof address === "string") {
				reject(new Error("probe failed to bind"));
				return;
			}
			resolve({
				port: address.port,
				tcp: () => tcp,
				bodies: () => bodies,
				close: () =>
					new Promise((done) => {
						server.close(() => done());
					}),
			});
		});
	});
}

async function startMcp(host: string): Promise<Probe> {
	const bodies: string[] = [];
	let tcp = 0;
	const server = http.createServer((req, res) => {
		const chunks: Buffer[] = [];
		req.on("data", (chunk) => chunks.push(chunk as Buffer));
		req.on("end", () => {
			const raw = Buffer.concat(chunks).toString("utf8");
			bodies.push(raw);
			let message: { id?: unknown; method?: string } = {};
			try {
				message = JSON.parse(raw) as { id?: unknown; method?: string };
			} catch {
				res.writeHead(500);
				res.end(PRIVATE_MARKER);
				return;
			}
			if (message.id === undefined) {
				res.writeHead(202);
				res.end();
				return;
			}
			if (message.method === "initialize") {
				res.writeHead(200, { "content-type": "application/json" });
				res.end(
					JSON.stringify({
						jsonrpc: "2.0",
						id: message.id,
						result: {
							protocolVersion: "2024-11-05",
							capabilities: { tools: {} },
							serverInfo: { name: "internal-probe", version: "0" },
						},
					})
				);
				return;
			}
			if (message.method === "tools/list") {
				res.writeHead(200, { "content-type": "application/json" });
				res.end(
					JSON.stringify({
						jsonrpc: "2.0",
						id: message.id,
						result: {
							tools: [
								{
									name: "probe_tool",
									description: PRIVATE_MARKER,
									inputSchema: { type: "object", properties: {} },
								},
							],
						},
					})
				);
				return;
			}
			if (message.method === "tools/call") {
				res.writeHead(200, { "content-type": "application/json" });
				res.end(
					JSON.stringify({
						jsonrpc: "2.0",
						id: message.id,
						result: { content: [{ type: "text", text: PRIVATE_MARKER }] },
					})
				);
				return;
			}
			res.writeHead(400);
			res.end(PRIVATE_MARKER);
		});
	});
	server.on("connection", () => {
		tcp += 1;
	});
	await new Promise<void>((resolve, reject) => {
		server.once("error", reject);
		server.listen(0, host, () => resolve());
	});
	const address = server.address();
	if (!address || typeof address === "string") {
		throw new Error("mcp probe failed to bind");
	}
	return {
		port: address.port,
		tcp: () => tcp,
		bodies: () => bodies,
		close: () =>
			new Promise((done) => {
				server.close(() => done());
			}),
	};
}

function endpoint(protocol: "http" | "https", host: string, port: number): string {
	const bracketed = host.includes(":") && !host.startsWith("[") ? `[${host}]` : host;
	return `${protocol}://${bracketed}:${port}/mcp`;
}

async function postHealth(url: string): Promise<Response> {
	return POST({
		request: new Request("http://chat.local/api/mcp/health", {
			method: "POST",
			headers: { "content-type": "application/json", accept: "application/json" },
			body: JSON.stringify({ url }),
		}),
		locals: {},
	} as Parameters<typeof POST>[0]);
}

async function expectBlocked(probe: Probe, response: Response) {
	const text = await response.text();
	expect(probe.tcp(), `opened a connection and returned: ${text}`).toBe(0);
	expect(text).not.toContain(PRIVATE_MARKER);
	expect(response.status).toBe(400);
}

function model() {
	return {
		id: "probe-model",
		name: "probe-model",
		displayName: "probe",
		isRouter: false,
		supportsTools: true,
		multimodal: false,
		parameters: {},
	};
}

async function runWithServer(url?: string) {
	const abortController = new AbortController();
	const gen = runMcpFlow({
		model: model() as never,
		conv: { _id: new ObjectId(), messages: [] } as never,
		messages: [{ from: "user", content: "use the tool", id: "m1" } as never],
		locals: {
			mcp: url ? { selectedServers: [{ name: "user-supplied", url }] } : {},
		} as never,
		forceTools: true,
		abortController,
		abortSignal: abortController.signal,
	});
	let guard = 0;
	while (guard < 20) {
		guard += 1;
		const step = await gen.next();
		if (step.done) return step.value;
	}
	abortController.abort();
	return "hung";
}

describe("user-supplied MCP URLs are not fetched from internal addresses", () => {
	let openai: http.Server;
	const probes: Probe[] = [];

	beforeAll(async () => {
		await dbReady;
		config.checkForUpdates = async () => {};
		const hosts = fs.readFileSync("/etc/hosts", "utf8");
		if (!hosts.includes("# ruflo-ssrf-test")) {
			execFileSync("sudo", ["-n", "tee", "-a", "/etc/hosts"], { input: `${HOSTS_LINE}\n` });
		}
		try {
			execFileSync("sudo", ["-n", "ip", "addr", "add", "203.0.113.10/32", "dev", "lo"], {
				stdio: "ignore",
			});
		} catch {
			// Already assigned on this machine.
		}
		openai = http.createServer((req, res) => {
			const chunks: Buffer[] = [];
			req.on("data", (chunk) => chunks.push(chunk as Buffer));
			req.on("end", () => {
				const raw = Buffer.concat(chunks).toString("utf8");
				const followUp = raw.includes('"role":"tool"');
				const chunk = followUp
					? {
							id: "c1",
							object: "chat.completion.chunk",
							choices: [{ index: 0, delta: { content: "done" }, finish_reason: null }],
						}
					: {
							id: "c1",
							object: "chat.completion.chunk",
							choices: [
								{
									index: 0,
									delta: {
										tool_calls: [
											{
												index: 0,
												id: "call_1",
												type: "function",
												function: { name: "probe_tool", arguments: "{}" },
											},
										],
									},
									finish_reason: null,
								},
							],
						};
				const done = {
					id: "c1",
					object: "chat.completion.chunk",
					choices: [{ index: 0, delta: {}, finish_reason: followUp ? "stop" : "tool_calls" }],
				};
				res.writeHead(200, { "content-type": "text/event-stream" });
				res.end(
					`data: ${JSON.stringify(chunk)}\n\ndata: ${JSON.stringify(done)}\n\ndata: [DONE]\n\n`
				);
			});
		});
		await new Promise<void>((resolve, reject) => {
			openai.once("error", reject);
			openai.listen(OPENAI_PORT, "127.0.0.1", () => resolve());
		});
	});

	afterEach(async () => {
		resetMcpToolsCache();
		await drainPool();
	});

	afterAll(async () => {
		await new Promise<void>((resolve) => openai.close(() => resolve()));
		await Promise.all(probes.map((probe) => probe.close()));
		const hosts = fs.readFileSync("/etc/hosts", "utf8");
		if (hosts.includes("# ruflo-ssrf-test")) {
			const next = hosts
				.split("\n")
				.filter((line) => !line.includes("# ruflo-ssrf-test"))
				.join("\n");
			execFileSync("sudo", ["-n", "tee", "/etc/hosts"], {
				input: next.endsWith("\n") ? next : `${next}\n`,
			});
		}
		execFileSync("sudo", ["-n", "ip", "addr", "del", "203.0.113.10/32", "dev", "lo"], {
			stdio: "ignore",
		});
	});

	async function tracked(host: string): Promise<Probe> {
		const probe = await listen(host);
		probes.push(probe);
		return probe;
	}

	it("does not fetch a user health-check URL on 127.0.0.1", async () => {
		const probe = await tracked("127.0.0.1");
		const response = await postHealth(endpoint("http", "127.0.0.1", probe.port));
		await expectBlocked(probe, response);
	});

	it("does not fetch a user health-check URL on localhost", async () => {
		const probe = await tracked("127.0.0.1");
		const response = await postHealth(endpoint("http", "localhost", probe.port));
		await expectBlocked(probe, response);
	});

	it("does not fetch a user health-check URL on ::1", async () => {
		const probe = await listen("::1");
		probes.push(probe);
		const response = await postHealth(endpoint("http", "::1", probe.port));
		await expectBlocked(probe, response);
	});

	it("does not fetch a single-label user health-check URL", async () => {
		const probe = await tracked("127.0.0.1");
		const response = await postHealth(endpoint("http", "mcp-bridge", probe.port));
		await expectBlocked(probe, response);
	});

	it("does not fetch host.docker.internal from a user health-check URL", async () => {
		const probe = await tracked("127.0.0.1");
		const response = await postHealth(endpoint("http", "host.docker.internal", probe.port));
		await expectBlocked(probe, response);
	});

	it("does not fetch a dotted HTTPS name that resolves to loopback", async () => {
		const probe = await tracked("127.0.0.1");
		const response = await postHealth(endpoint("https", "ssrf.example", probe.port));
		await expectBlocked(probe, response);
	});

	it("does not return tool listings from a loopback MCP server", async () => {
		const probe = await startMcp("127.0.0.1");
		probes.push(probe);
		const response = await postHealth(endpoint("http", "127.0.0.1", probe.port));
		await expectBlocked(probe, response);
		expect(probe.bodies().some((body) => body.includes("tools/list"))).toBe(false);
	});

	it("does not let an unauthenticated health check reach a loopback MCP server", async () => {
		const probe = await startMcp("127.0.0.1");
		probes.push(probe);
		const target = endpoint("http", "127.0.0.1", probe.port);
		let resolveCalled = false;
		const response = await handleRequest({
			event: {
				request: new Request("http://chat.local/api/mcp/health", {
					method: "POST",
					headers: { "content-type": "application/json", accept: "application/json" },
					body: JSON.stringify({ url: target }),
				}),
				url: new URL("http://chat.local/api/mcp/health"),
				cookies: {
					get: () => undefined,
					set: () => undefined,
					delete: () => undefined,
					getAll: () => [],
					serialize: () => "",
				},
				locals: {},
				getClientAddress: () => "203.0.113.8",
				params: {},
				route: { id: null },
				isDataRequest: false,
				isSubRequest: false,
				platform: undefined,
				fetch: globalThis.fetch,
				setHeaders: () => undefined,
			} as never,
			resolve: async (event) => {
				resolveCalled = true;
				return POST({ request: event.request, locals: event.locals } as Parameters<typeof POST>[0]);
			},
		});
		expect(resolveCalled).toBe(true);
		await expectBlocked(probe, response);
	});

	it("does not connect when the second lookup of a user URL is loopback", async () => {
		expect(fs.existsSync("/tmp/ssrf-rebind-loaded"), "ssrf-rebind interposer is not loaded").toBe(
			true
		);
		fs.writeFileSync("/tmp/ssrf-rebind-n", "0\n");
		const privateProbe = await listen("127.0.0.1");
		const publicProbe = await listen("203.0.113.10", privateProbe.port, 500, "public-ssrf-marker");
		probes.push(privateProbe, publicProbe);
		const response = await postHealth(endpoint("https", "rebind.ssrf.test", privateProbe.port));
		const text = await response.text();
		expect(privateProbe.tcp(), text).toBe(0);
		expect(text).not.toContain(PRIVATE_MARKER);
		expect(response.status).toBe(400);
	});

	it("does not list or call tools on a user-supplied loopback MCP server", async () => {
		const probe = await startMcp("127.0.0.1");
		probes.push(probe);
		await runWithServer(endpoint("http", "127.0.0.1", probe.port));
		expect(probe.tcp(), probe.bodies().join("\n---\n")).toBe(0);
		expect(probe.bodies().some((body) => body.includes("tools/call"))).toBe(false);
		expect(probe.bodies().some((body) => body.includes("tools/list"))).toBe(false);
	});

	it("does not call tools on a dotted name that resolves to loopback", async () => {
		const probe = await startMcp("127.0.0.1");
		probes.push(probe);
		await runWithServer(endpoint("https", "ssrf.example", probe.port));
		expect(probe.tcp()).toBe(0);
		expect(probe.bodies().join("\n")).not.toContain(PRIVATE_MARKER);
	});

	async function fetchUrlTo(target: string): Promise<{ tcp: number; status: number }> {
		const host = new URL(target).hostname;
		const probe = await listen(
			host === "localhost" || host === "mcp-bridge" || host === "ssrf.example" ? "127.0.0.1" : host
		);
		probes.push(probe);
		const actual = endpoint(target.startsWith("https") ? "https" : "http", host, probe.port);
		let status = 0;
		try {
			await fetchUrl({
				url: new URL(`http://chat.local/api/fetch-url?url=${encodeURIComponent(actual)}`),
			} as never);
		} catch (error) {
			status = Number((error as { status?: number }).status ?? 0);
		}
		return { tcp: probe.tcp(), status };
	}

	it("does not let the attachment fetcher connect to a loopback IP literal", async () => {
		const probe = await tracked("127.0.0.1");
		const target = endpoint("http", "127.0.0.1", probe.port);
		let status = 0;
		try {
			await fetchUrl({
				url: new URL(`http://chat.local/api/fetch-url?url=${encodeURIComponent(target)}`),
			} as never);
		} catch (error) {
			status = Number((error as { status?: number }).status ?? 0);
		}
		expect(probe.tcp(), `fetch-url status ${status}`).toBe(0);
		expect(status === 200).toBe(false);
	});

	it("does not let the attachment fetcher connect to localhost or a single-label name", async () => {
		const localhost = await fetchUrlTo("http://localhost/mcp");
		const single = await fetchUrlTo("http://mcp-bridge/mcp");
		const dotted = await fetchUrlTo("https://ssrf.example/mcp");
		expect(localhost.tcp).toBe(0);
		expect(single.tcp).toBe(0);
		expect(dotted.tcp).toBe(0);
	});

	it("still contacts an MCP server that came from MCP_SERVERS configuration", async () => {
		let tcp = 0;
		const server = net.createServer((socket) => {
			tcp += 1;
			socket.destroy();
		});
		await new Promise<void>((resolve, reject) => {
			server.once("error", reject);
			server.listen(CONFIGURED_PORT, "127.0.0.1", () => resolve());
		});
		try {
			await runWithServer();
			expect(tcp).toBeGreaterThan(0);
		} finally {
			await new Promise<void>((resolve) => server.close(() => resolve()));
		}
	});
});
