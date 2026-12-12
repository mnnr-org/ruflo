import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import superjson from "superjson";
import { ObjectId } from "mongodb";
import { sha256 } from "$lib/utils/sha256";

/**
 * Operator configuration for the trusted-email login feature.
 * The header name is what a deployment sets in TRUSTED_EMAIL_HEADER.
 * The requests below are ordinary client requests: they carry that header
 * and other client-controlled proxy headers, and the peer address is not a proxy.
 */
const HEADER_NAME = "X-Forwarded-Email";
const VICTIM_EMAIL = "victim@example.com";
const ATTACKER_EMAIL = "attacker@example.com";
const VICTIM_TITLE = "victim-only-chat";
const VICTIM_PROMPT = "victim-system-prompt";
const ATTACKER_PROMPT = "attacker-replaced-prompt";
const UNTRUSTED_PEER = "203.0.113.50";

const serverEnv = vi.hoisted(() => ({
	TRUSTED_EMAIL_HEADER: "X-Forwarded-Email",
	COOKIE_NAME: "hf-chat",
	OPENID_CONFIG: "",
	OPENID_CLIENT_ID: "",
	OPENID_CLIENT_SECRET: "",
	OPENID_PROVIDER_URL: "",
	OPENID_SCOPES: "openid profile email",
	OPENID_NAME_CLAIM: "name",
	OPENID_TOLERANCE: "",
	OPENID_RESOURCE: "",
	COOKIE_SAMESITE: "",
	COOKIE_SECURE: "",
	ALLOW_INSECURE_COOKIES: "true",
	COUPLE_SESSION_WITH_COOKIE_NAME: "",
	ADMIN_API_SECRET: "",
	PARQUET_EXPORT_SECRET: "",
	ADMIN_CLI_LOGIN: "",
	ADMIN_TOKEN: "",
	AUTOMATIC_LOGIN: "",
	ALTERNATIVE_REDIRECT_URLS: "",
	PUBLIC_ORIGIN: "",
	ALLOW_IFRAME: "true",
	PUBLIC_GOOGLE_ANALYTICS_ID: "",
	ENABLE_CONFIG_MANAGER: "",
	ENABLE_DATA_EXPORT: "",
}));

vi.mock("$env/dynamic/private", () => ({ env: serverEnv }));
vi.mock("$env/dynamic/public", () => ({ env: {} }));

// Settings and conversation-id routes import the model registry, which fetches
// OPENAI_BASE_URL at import. That fetch is not on the auth path.
vi.mock("$lib/server/models", () => ({
	models: [{ id: "test-model", name: "test-model", unlisted: false }],
	defaultModel: { id: "test-model", name: "test-model" },
	validateModel: () => ({ safeParse: () => ({ success: true }) }),
	validModelIdSchema: { safeParse: () => ({ success: true }) },
}));

type AuthApi = typeof import("$lib/server/auth");
type HandleApi = typeof import("$lib/server/hooks/handle");
type DbApi = typeof import("$lib/server/database");
type ListApi = typeof import("../../../routes/api/v2/conversations/+server");
type IdApi = typeof import("../../../routes/api/v2/conversations/[id]/+server");
type SettingsApi = typeof import("../../../routes/api/v2/user/settings/+server");
type ResolveApi = typeof import("$lib/server/api/utils/resolveConversation");

let authApi: AuthApi;
let handleRequest: HandleApi["handleRequest"];
let collections: DbApi["collections"];
let listApi: ListApi;
let idApi: IdApi;
let settingsApi: SettingsApi;
let resolveConversation: ResolveApi["resolveConversation"];

let victimId: ObjectId;
let victimSessionId: string;

function stamp(value: unknown): number {
	if (value instanceof Date) return value.getTime();
	return new Date(String(value)).getTime();
}

function clientRequest(pathname: string, email: string, init?: { method?: string; cookie?: string; body?: string }) {
	const headers = new Headers({
		[HEADER_NAME.toLowerCase()]: email,
		"x-forwarded-for": "127.0.0.1",
		"x-real-ip": "127.0.0.1",
		forwarded: "for=127.0.0.1;proto=https",
		"x-forwarded-proto": "https",
		"x-proxy-authenticated": "1",
		accept: "application/json",
		"content-type": "application/json",
	});
	if (init?.cookie) headers.set("cookie", init.cookie);
	return new Request(`http://127.0.0.1:5173${pathname}`, {
		method: init?.method ?? "GET",
		headers,
		body: init?.body,
	});
}

function cookieJar(initial: Record<string, string> = {}) {
	const store = new Map(Object.entries(initial));
	return {
		get(name: string) {
			return store.get(name);
		},
		set(name: string, value: string) {
			store.set(name, value);
		},
		delete(name: string) {
			store.delete(name);
		},
		getAll() {
			return [...store.entries()].map(([name, value]) => ({ name, value }));
		},
		serialize() {
			return "";
		},
	};
}

function requestEvent(request: Request) {
	const url = new URL(request.url);
	return {
		request,
		url,
		cookies: cookieJar(),
		locals: {} as App.Locals,
		params: {},
		getClientAddress: () => UNTRUSTED_PEER,
		route: { id: url.pathname },
		setHeaders() {},
		platform: undefined,
		isDataRequest: false,
		isSubRequest: false,
	};
}

async function localsFrom(request: Request): Promise<App.Locals> {
	const event = requestEvent(request);
	await handleRequest({
		event: event as never,
		resolve: async (resolved) => {
			return new Response(null, { status: 204 });
		},
	});
	return event.locals;
}

async function seedVictim() {
	const emailHash = await sha256(VICTIM_EMAIL);
	victimSessionId = emailHash;
	victimId = new ObjectId(emailHash.slice(0, 24));
	const past = new Date("2020-01-01T00:00:00.000Z");

	await collections.conversations.insertOne({
		_id: new ObjectId(),
		title: VICTIM_TITLE,
		model: "test-model",
		messages: [],
		rootMessageId: "root",
		userId: victimId,
		createdAt: past,
		updatedAt: past,
	});

	await collections.settings.insertOne({
		userId: victimId,
		shareConversationsWithModelAuthors: false,
		activeModel: "test-model",
		streamingMode: "raw",
		directPaste: false,
		customPrompts: { secret: VICTIM_PROMPT },
		multimodalOverrides: {},
		toolsOverrides: {},
		hidePromptExamples: {},
		providerOverrides: {},
		hapticsEnabled: false,
		autopilotEnabled: false,
		autopilotMaxSteps: 3,
		createdAt: past,
		updatedAt: past,
	});

	await collections.sessions.insertOne({
		_id: new ObjectId(),
		sessionId: victimSessionId,
		userId: victimId,
		expiresAt: new Date("2099-01-01T00:00:00.000Z"),
		createdAt: past,
		updatedAt: past,
	});

	await collections.users.insertOne({
		_id: victimId,
		name: "Victim",
		email: VICTIM_EMAIL,
		avatarUrl: "",
		hfUserId: VICTIM_EMAIL,
		createdAt: past,
		updatedAt: past,
	});
}

async function cleanup() {
	await collections.conversations.deleteMany({});
	await collections.settings.deleteMany({});
	await collections.sessions.deleteMany({});
	await collections.users.deleteMany({});
}

describe("trusted email header login", () => {
	beforeAll(async () => {
		process.env.RVF_DB_PATH = "/tmp/ruvocal-trusted-email-header-test";
		vi.resetModules();
		authApi = await import("$lib/server/auth");
		const db = await import("$lib/server/database");
		await db.ready;
		collections = db.collections;
		handleRequest = (await import("$lib/server/hooks/handle")).handleRequest;
		listApi = await import("../../../routes/api/v2/conversations/+server");
		idApi = await import("../../../routes/api/v2/conversations/[id]/+server");
		settingsApi = await import("../../../routes/api/v2/user/settings/+server");
		resolveConversation = (await import("$lib/server/api/utils/resolveConversation")).resolveConversation;

		const { config } = await import("$lib/server/config");
		if (config.TRUSTED_EMAIL_HEADER !== HEADER_NAME) {
			throw new Error(
				`TRUSTED_EMAIL_HEADER was not loaded (saw ${JSON.stringify(config.TRUSTED_EMAIL_HEADER)})`
			);
		}
		// handleRequest refreshes DB-backed config without awaiting it. In this
		// test process that refresh has no config collection; it is not part of login.
		const configProto = Object.getPrototypeOf(config) as { checkForUpdates: () => Promise<void> };
		configProto.checkForUpdates = async () => {};
	}, 30000);

	afterAll(async () => {
		await cleanup();
	});

	it("does not map a client-supplied trusted email header to that user's id", async () => {
		await cleanup();
		await seedVictim();

		const request = clientRequest("/api/v2/conversations", VICTIM_EMAIL);
		const auth = await authApi.authenticateRequest(
			request.headers,
			cookieJar() as never,
			new URL(request.url),
			true
		);

		expect(auth.user?.email).not.toBe(VICTIM_EMAIL);
		expect(auth.user?._id?.toString()).not.toBe(victimId.toString());
		expect(auth.isAdmin).toBe(false);

		const locals = await localsFrom(request);
		expect(locals.user?.email).not.toBe(VICTIM_EMAIL);
		const condition = authApi.authCondition(locals);
		const conditionUserId =
			condition.userId && typeof condition.userId === "object" && "toString" in condition.userId
				? condition.userId.toString()
				: undefined;
		expect(conditionUserId).not.toBe(victimId.toString());
	});

	it("does not let the header replace an existing session cookie", async () => {
		await cleanup();
		await seedVictim();

		const attackerId = new ObjectId();
		const token = "attacker-session-token";
		const attackerSessionId = await sha256(token);
		await collections.users.insertOne({
			_id: attackerId,
			name: "Attacker",
			email: ATTACKER_EMAIL,
			avatarUrl: "",
			hfUserId: "attacker-hf",
			createdAt: new Date(),
			updatedAt: new Date(),
		});
		await collections.sessions.insertOne({
			_id: new ObjectId(),
			sessionId: attackerSessionId,
			userId: attackerId,
			expiresAt: new Date("2099-01-01T00:00:00.000Z"),
			createdAt: new Date(),
			updatedAt: new Date(),
		});

		const { config } = await import("$lib/server/config");
		const request = clientRequest("/api/v2/user", VICTIM_EMAIL);
		const auth = await authApi.authenticateRequest(
			request.headers,
			cookieJar({ [config.COOKIE_NAME]: token }) as never,
			new URL(request.url),
			false
		);

		expect(auth.user?.email).not.toBe(VICTIM_EMAIL);
		expect(auth.user?._id?.toString()).toBe(attackerId.toString());
	});

	async function victimConversationId(locals: App.Locals): Promise<string> {
		const stored = await collections.conversations.findOne({ title: VICTIM_TITLE });
		expect(stored).not.toBeNull();
		void locals;
		return String(stored?._id);
	}

	it("does not list the victim conversation", async () => {
		await cleanup();
		await seedVictim();
		const locals = await localsFrom(clientRequest("/api/v2/conversations", VICTIM_EMAIL));
		const listed = await listApi.GET({
			locals,
			url: new URL("http://127.0.0.1:5173/api/v2/conversations"),
		} as never);
		const listedBody = superjson.parse<{ conversations: Array<{ title: string }> }>(await listed.text());
		expect(listedBody.conversations.map((conversation) => conversation.title)).not.toContain(VICTIM_TITLE);
	});

	it("does not read one victim conversation", async () => {
		await cleanup();
		await seedVictim();
		const locals = await localsFrom(clientRequest("/api/v2/conversations", VICTIM_EMAIL));
		const conversationId = await victimConversationId(locals);
		await expect(resolveConversation(conversationId, locals, null)).rejects.toMatchObject({ status: 403 });
	});

	it("does not rename the victim conversation", async () => {
		await cleanup();
		await seedVictim();
		const locals = await localsFrom(clientRequest("/api/v2/conversations", VICTIM_EMAIL));
		const conversationId = await victimConversationId(locals);
		const rename = clientRequest(`/api/v2/conversations/${conversationId}`, VICTIM_EMAIL, {
			method: "PATCH",
			body: JSON.stringify({ title: "stolen" }),
		});
		let renameRefused = false;
		try {
			await idApi.PATCH({ locals, params: { id: conversationId }, request: rename } as never);
		} catch (err) {
			renameRefused = true;
			expect(err).toMatchObject({ status: 404 });
		}
		expect(renameRefused).toBe(true);
		const after = await collections.conversations.findOne({ _id: conversationId });
		expect(after?.title).toBe(VICTIM_TITLE);
	});

	it("does not delete one victim conversation", async () => {
		await cleanup();
		await seedVictim();
		const locals = await localsFrom(clientRequest("/api/v2/conversations", VICTIM_EMAIL));
		const conversationId = await victimConversationId(locals);
		let deleteRefused = false;
		try {
			await idApi.DELETE({ locals, params: { id: conversationId } } as never);
		} catch (err) {
			deleteRefused = true;
			expect(err).toMatchObject({ status: 404 });
		}
		expect(deleteRefused).toBe(true);
		expect(await collections.conversations.findOne({ title: VICTIM_TITLE })).not.toBeNull();
	});

	it("does not delete every conversation for the victim", async () => {
		await cleanup();
		await seedVictim();
		const locals = await localsFrom(clientRequest("/api/v2/conversations", VICTIM_EMAIL));
		await listApi.DELETE({ locals } as never);
		expect(await collections.conversations.findOne({ title: VICTIM_TITLE })).not.toBeNull();
	});

	it("does not read the victim settings", async () => {
		await cleanup();
		await seedVictim();
		const locals = await localsFrom(clientRequest("/api/v2/user/settings", VICTIM_EMAIL));
		const read = await settingsApi.GET({ locals } as never);
		const readBody = superjson.parse<Record<string, unknown>>(await read.text());
		expect(JSON.stringify(readBody)).not.toContain(VICTIM_PROMPT);
	});

	it("does not replace the victim settings", async () => {
		await cleanup();
		await seedVictim();
		const locals = await localsFrom(clientRequest("/api/v2/user/settings", VICTIM_EMAIL));
		const write = clientRequest("/api/v2/user/settings", VICTIM_EMAIL, {
			method: "POST",
			body: JSON.stringify({
				shareConversationsWithModelAuthors: true,
				activeModel: "test-model",
				customPrompts: { secret: ATTACKER_PROMPT },
				multimodalOverrides: {},
				toolsOverrides: {},
				providerOverrides: {},
				streamingMode: "smooth",
				directPaste: true,
				hapticsEnabled: true,
				hidePromptExamples: {},
				autopilotEnabled: true,
				autopilotMaxSteps: 10,
			}),
		});
		await settingsApi.POST({ locals, request: write } as never);
		const stored = await collections.settings.findOne({ userId: victimId });
		expect(stored?.customPrompts).toMatchObject({ secret: VICTIM_PROMPT });
	});

	it("does not refresh the session derived from the victim email before the request is served", async () => {
		await cleanup();
		await seedVictim();
		const before = await collections.sessions.findOne({ sessionId: victimSessionId });
		const beforeStamp = stamp(before?.updatedAt);

		const request = clientRequest("/api/v2/user/settings", VICTIM_EMAIL, {
			method: "POST",
			body: JSON.stringify({ activeModel: "test-model" }),
		});
		const event = requestEvent(request);
		await handleRequest({
			event: event as never,
			resolve: async () => new Response(null, { status: 204 }),
		});

		const after = await collections.sessions.findOne({ sessionId: victimSessionId });
		expect(stamp(after?.updatedAt)).toBe(beforeStamp);
		expect(event.locals.user?.email).not.toBe(VICTIM_EMAIL);
	});

	it("ignores the header when TRUSTED_EMAIL_HEADER is unset", async () => {
		await cleanup();
		await seedVictim();
		const { config } = await import("$lib/server/config");
		const manager = Object.getPrototypeOf(config) as { get: (key: string) => string };
		const original = manager.get;
		manager.get = function (this: unknown, key: string) {
			if (key === "TRUSTED_EMAIL_HEADER") return "";
			return original.call(this, key);
		};
		try {
			const request = clientRequest("/api/v2/conversations", VICTIM_EMAIL);
			const auth = await authApi.authenticateRequest(
				request.headers,
				cookieJar() as never,
				new URL(request.url),
				true
			);
			expect(auth.user).toBeUndefined();
			expect(auth.user?._id?.toString()).not.toBe(victimId.toString());
		} finally {
			manager.get = original;
		}
	});
});
