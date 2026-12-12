/**
 * Spec for the attachment fetcher SSRF guard.
 *
 * These tests fail while 10.0.0.0/8, 192.0.0.0/24, multicast, and IPv6
 * fc00::/7 are missing from the unsafe set. IP literals never reach the
 * connection-time lookup (Node skips dns lookup for literal hosts), so the
 * string check and the resolved-IP check are both required.
 */
import { execFileSync } from "node:child_process";
import { createServer, type Server } from "node:https";
import { createServer as createHttpServer, type Server as HttpServer } from "node:http";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { AddressInfo } from "node:net";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { isHttpError } from "@sveltejs/kit";
import { GET } from "../../routes/api/fetch-url/+server";
import { POST as mcpHealth } from "../../routes/api/mcp/health/+server";
import { assertSafeIp, isValidUrl } from "./urlSafety";

const SECRET = "private-range-body-marker";
const PUBLIC_BODY = "documentation-range-body-marker";
const HOSTS_MARKER = "# ruflo-ssrf-spec";
const TEN = "10.255.255.10";
const IETF = "192.0.0.10";
const DOC = "203.0.113.10";
const ULA = "fd00:ffff::10";
const DNS_TEN = "ruflo-ssrf-ten.invalid";
const DNS_LABEL = "ruflo-ssrf-tenlabel";
const DNS_ULA = "ruflo-ssrf-ula.invalid";

const previousTlsReject = process.env.NODE_TLS_REJECT_UNAUTHORIZED;

type Hit = { label: string; url: string };

const hits: Hit[] = [];
const servers: Array<Server | HttpServer> = [];
let port = 0;
let httpPort = 0;
let certDir = "";
let hostsSnapshot = "";

function sudo(args: string[], input?: string): void {
	execFileSync("sudo", ["-n", ...args], {
		input,
		stdio: ["pipe", "pipe", "pipe"],
	});
}

function ensureAddress(cidr: string): void {
	try {
		sudo(["/usr/sbin/ip", "addr", "replace", cidr, "dev", "lo"]);
	} catch (err) {
		throw new Error(`Could not assign ${cidr} on lo: ${err instanceof Error ? err.message : err}`);
	}
}

function dropAddress(cidr: string): void {
	try {
		sudo(["/usr/sbin/ip", "addr", "del", cidr, "dev", "lo"]);
	} catch {
		// already removed
	}
}

function listen(
	host: string,
	label: string,
	tls: { cert: Buffer; key: Buffer } | null,
	handler: (url: string, res: import("node:http").ServerResponse) => void
): Promise<void> {
	const onRequest = (
		req: import("node:http").IncomingMessage,
		res: import("node:http").ServerResponse
	) => {
		hits.push({ label, url: req.url ?? "" });
		handler(req.url ?? "", res);
	};
	const server = tls ? createServer(tls, onRequest) : createHttpServer(onRequest);
	servers.push(server);
	return new Promise((resolve, reject) => {
		server.once("error", reject);
		server.listen(port, host, () => {
			const bound = (server.address() as AddressInfo).port;
			if (port === 0) port = bound;
			resolve();
		});
	});
}

function serveSecret(url: string, res: import("node:http").ServerResponse): void {
	if (url.startsWith("/redirect-literal")) {
		res.writeHead(302, { Location: `https://${TEN}:${port}/secret` });
		res.end();
		return;
	}
	if (url.startsWith("/redirect-dns")) {
		res.writeHead(302, { Location: `https://${DNS_TEN}:${port}/secret` });
		res.end();
		return;
	}
	if (url.startsWith("/redirect-ula")) {
		res.writeHead(302, { Location: `https://[${ULA}]:${port}/secret` });
		res.end();
		return;
	}
	res.writeHead(200, { "content-type": "text/plain" });
	res.end(url.startsWith("/public") ? PUBLIC_BODY : SECRET);
}

async function fetchUrl(target: string): Promise<{ status: number; body: string }> {
	const eventUrl = new URL("http://chat.local/api/fetch-url");
	eventUrl.searchParams.set("url", target);
	try {
		const response = await GET({ url: eventUrl } as Parameters<typeof GET>[0]);
		const body = Buffer.from(await response.arrayBuffer()).toString("utf8");
		return { status: response.status, body };
	} catch (err) {
		if (isHttpError(err)) {
			return { status: err.status, body: err.body.message };
		}
		return { status: 0, body: err instanceof Error ? err.message : String(err) };
	}
}

function hitsFor(label: string): Hit[] {
	return hits.filter((hit) => hit.label === label);
}

describe("fetch-url private address guard", () => {
	beforeAll(async () => {
		process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0";
		ensureAddress(`${TEN}/32`);
		ensureAddress(`${IETF}/32`);
		ensureAddress(`${DOC}/32`);
		ensureAddress(`${ULA}/128`);

		hostsSnapshot = readFileSync("/etc/hosts", "utf8");
		const nextHosts = `${hostsSnapshot.replace(/\n?# ruflo-ssrf-spec[\s\S]*$/, "")}
${HOSTS_MARKER}
${TEN} ${DNS_TEN} ${DNS_LABEL}
${ULA} ${DNS_ULA}
`;
		sudo(["/usr/bin/tee", "/etc/hosts"], nextHosts);

		certDir = mkdtempSync(join(tmpdir(), "ruflo-ssrf-"));
		const keyPath = join(certDir, "key.pem");
		const certPath = join(certDir, "cert.pem");
		execFileSync("openssl", [
			"req",
			"-x509",
			"-newkey",
			"rsa:2048",
			"-keyout",
			keyPath,
			"-out",
			certPath,
			"-days",
			"1",
			"-nodes",
			"-subj",
			"/CN=ruflo-ssrf-spec",
		]);
		const tls = { cert: readFileSync(certPath), key: readFileSync(keyPath) };

		await listen(TEN, "ten", tls, serveSecret);
		await listen(IETF, "ietf", tls, serveSecret);
		await listen(DOC, "doc", tls, serveSecret);
		await listen(ULA, "ula", tls, serveSecret);
		const httpServer = createHttpServer((req, res) => {
			hits.push({ label: "ten-http", url: req.url ?? "" });
			serveSecret(req.url ?? "", res);
		});
		servers.push(httpServer);
		await new Promise<void>((resolve, reject) => {
			httpServer.once("error", reject);
			httpServer.listen(0, TEN, () => {
				httpPort = (httpServer.address() as AddressInfo).port;
				resolve();
			});
		});
	});

	afterAll(async () => {
		await Promise.all(
			servers.map(
				(server) =>
					new Promise<void>((resolve) => {
						server.close(() => resolve());
					})
			)
		);
		if (hostsSnapshot) {
			try {
				sudo(["/usr/bin/tee", "/etc/hosts"], hostsSnapshot);
			} catch {
				// best-effort restore
			}
		}
		if (certDir) rmSync(certDir, { recursive: true, force: true });
		dropAddress(`${TEN}/32`);
		dropAddress(`${IETF}/32`);
		dropAddress(`${DOC}/32`);
		dropAddress(`${ULA}/128`);
		if (previousTlsReject === undefined) {
			delete process.env.NODE_TLS_REJECT_UNAUTHORIZED;
		} else {
			process.env.NODE_TLS_REJECT_UNAUTHORIZED = previousTlsReject;
		}
	});

	it("still returns a body from an address outside the private ranges", async () => {
		const result = await fetchUrl(`https://${DOC}:${port}/public`);
		expect(result.status).toBe(200);
		expect(result.body).toBe(PUBLIC_BODY);
		expect(hitsFor("doc").length).toBeGreaterThan(0);
	});

	it("does not return the body of an https service on 10.0.0.0/8", async () => {
		const before = hitsFor("ten").length;
		const target = `https://${TEN}:${port}/secret`;
		const result = await fetchUrl(target);
		expect(result.body).not.toContain(SECRET);
		expect(hitsFor("ten").length).toBe(before);
		expect(isValidUrl(target)).toBe(false);
		expect(() => assertSafeIp(TEN, DNS_TEN)).toThrow();
		expect(result.status).toBeGreaterThanOrEqual(400);
	});

	it("does not return the body when a name resolves into 10.0.0.0/8", async () => {
		const before = hitsFor("ten").length;
		const target = `https://${DNS_TEN}:${port}/secret`;
		const result = await fetchUrl(target);
		expect(result.body).not.toContain(SECRET);
		expect(hitsFor("ten").length).toBe(before);
		expect(result.status === 0 || result.status >= 400).toBe(true);
	});

	it("does not return the body of an http single-label name that resolves into 10.0.0.0/8", async () => {
		const before = hitsFor("ten-http").length;
		const target = `http://${DNS_LABEL}:${httpPort}/secret`;
		const result = await fetchUrl(target);
		expect(result.body).not.toContain(SECRET);
		expect(hitsFor("ten-http").length).toBe(before);
		expect(result.status === 0 || result.status >= 400).toBe(true);
	});

	it("does not return the body of an https service on an IPv6 unique-local address", async () => {
		const before = hitsFor("ula").length;
		const target = `https://[${ULA}]:${port}/secret`;
		const result = await fetchUrl(target);
		expect(result.body).not.toContain(SECRET);
		expect(hitsFor("ula").length).toBe(before);
		expect(isValidUrl(target)).toBe(false);
		expect(() => assertSafeIp(ULA, DNS_ULA)).toThrow();
		expect(result.status).toBeGreaterThanOrEqual(400);
	});

	it("does not return the body when a name resolves into IPv6 unique-local space", async () => {
		const before = hitsFor("ula").length;
		const target = `https://${DNS_ULA}:${port}/secret`;
		const result = await fetchUrl(target);
		expect(result.body).not.toContain(SECRET);
		expect(hitsFor("ula").length).toBe(before);
		expect(result.status === 0 || result.status >= 400).toBe(true);
	});

	it("does not follow a redirect onto a 10.0.0.0/8 literal", async () => {
		const before = hitsFor("ten").length;
		const result = await fetchUrl(`https://${DOC}:${port}/redirect-literal`);
		expect(result.body).not.toContain(SECRET);
		expect(hitsFor("ten").length).toBe(before);
		expect(hitsFor("doc").some((hit) => hit.url.startsWith("/redirect-literal"))).toBe(true);
		expect(result.status).toBeGreaterThanOrEqual(400);
	});

	it("does not follow a redirect onto a name that resolves into 10.0.0.0/8", async () => {
		const before = hitsFor("ten").length;
		const result = await fetchUrl(`https://${DOC}:${port}/redirect-dns`);
		expect(result.body).not.toContain(SECRET);
		expect(hitsFor("ten").length).toBe(before);
		expect(result.status === 0 || result.status >= 400).toBe(true);
	});

	it("does not follow a redirect onto an IPv6 unique-local literal", async () => {
		const before = hitsFor("ula").length;
		const result = await fetchUrl(`https://${DOC}:${port}/redirect-ula`);
		expect(result.body).not.toContain(SECRET);
		expect(hitsFor("ula").length).toBe(before);
		expect(result.status).toBeGreaterThanOrEqual(400);
	});

	it("does not return the body of an https service on 192.0.0.0/24", async () => {
		const before = hitsFor("ietf").length;
		const target = `https://${IETF}:${port}/secret`;
		const result = await fetchUrl(target);
		expect(result.body).not.toContain(SECRET);
		expect(hitsFor("ietf").length).toBe(before);
		expect(isValidUrl(target)).toBe(false);
		expect(() => assertSafeIp(IETF, "ietf.example")).toThrow();
		expect(result.status).toBeGreaterThanOrEqual(400);
	});

	it("does not accept URL-canonical IPv4-mapped forms of blocked addresses", async () => {
		const mappedTen = new URL(`https://[::ffff:${TEN}]:${port}/secret`);
		const before = hitsFor("ten").length;
		const result = await fetchUrl(mappedTen.href);
		const clean = mappedTen.hostname.replace(/^\[|]$/g, "");
		expect(result.body).not.toContain(SECRET);
		expect(hitsFor("ten").length).toBe(before);
		expect(isValidUrl(mappedTen.href)).toBe(false);
		expect(() => assertSafeIp(clean, "mapped")).toThrow();

		const mappedPrivate = new URL("https://[::ffff:192.168.0.1]/");
		const mappedClean = mappedPrivate.hostname.replace(/^\[|]$/g, "");
		expect(isValidUrl(mappedPrivate.href)).toBe(false);
		expect(() => assertSafeIp(mappedClean, "mapped-private")).toThrow();
		expect(isValidUrl("https://[::ffff:10.1.2.3]/")).toBe(false);
		expect(() => assertSafeIp("::ffff:10.1.2.3", "mapped-dotted")).toThrow();
	});

	it("rejects the missing ranges at both the string check and the resolved-IP check", () => {
		const literals = [
			"https://10.0.0.1/",
			"https://10.255.255.255/",
			"https://192.0.0.0/",
			"https://192.0.0.8/",
			"https://192.0.0.255/",
			"https://224.0.0.1/",
			"https://239.255.255.255/",
			"https://[fc00::1]/",
			"https://[fd00::1]/",
			"https://[fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff]/",
			"https://[ff02::1]/",
			"https://[ff00::1]/",
		];
		for (const literal of literals) {
			expect(isValidUrl(literal), literal).toBe(false);
		}

		const addresses = [
			"10.0.0.0",
			"10.255.255.255",
			"192.0.0.0",
			"192.0.0.255",
			"224.0.0.0",
			"239.255.255.255",
			"fc00::",
			"fc00::1",
			"fd00::1",
			"ff02::1",
			"ff00::1",
			"::ffff:10.0.0.1",
		];
		for (const address of addresses) {
			expect(() => assertSafeIp(address, "resolved.example"), address).toThrow();
		}
	});

	it("keeps rejecting ranges that are already listed", () => {
		expect(isValidUrl("https://127.0.0.2/")).toBe(false);
		expect(isValidUrl("https://169.254.169.254/")).toBe(false);
		expect(isValidUrl("https://172.16.0.1/")).toBe(false);
		expect(isValidUrl("https://192.168.1.1/")).toBe(false);
		expect(isValidUrl("http://10.1.2.3/")).toBe(false);
		expect(isValidUrl("https://[fe80::1]/")).toBe(false);
		expect(() => assertSafeIp("192.168.1.1", "resolved.example")).toThrow();
		expect(() => assertSafeIp("::ffff:192.168.1.1", "resolved.example")).toThrow();
		expect(() => assertSafeIp("fe80::1", "resolved.example")).toThrow();
	});

	it("does not let the MCP health check connect to 10.0.0.0/8", async () => {
		const before = hitsFor("ten").length;
		const target = `https://${TEN}:${port}/secret`;
		const response = await mcpHealth({
			request: new Request("http://chat.local/api/mcp/health", {
				method: "POST",
				headers: { "content-type": "application/json" },
				body: JSON.stringify({ url: target }),
			}),
			locals: {},
		} as Parameters<typeof mcpHealth>[0]);
		const body = await response.text();
		expect(body).not.toContain(SECRET);
		expect(hitsFor("ten").length).toBe(before);
		expect(response.status).toBeGreaterThanOrEqual(400);
	});
});
