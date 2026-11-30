import { afterAll, afterEach, beforeAll, describe, expect, test } from "bun:test";
import { FUTURITY_META_KEY, type DataDeclaration, type PluginManifestInput } from "@futurity/plugin-manifest";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { exportJWK, generateKeyPair, SignJWT, type CryptoKey } from "jose";
import { z } from "zod";
import { DATA_SETS_URI, mcp, type McpApp } from "./app";
import type { FuturityIdentity } from "./identity";

const ISSUER = "https://api.futurity.test";
const REMOTE = "http://localhost/mcp";

const manifest: PluginManifestInput = {
  name: "work.futurity/meridian-orders",
  title: "Meridian orders",
  description: "Orders and customers from the Meridian order desk",
  version: "1.0.0",
  remotes: [{ type: "streamable-http", url: REMOTE }],
  _meta: {
    [FUTURITY_META_KEY]: {
      specVersion: 5,
      developer: { email: "developer@example.com" },
      credentials: [
        {
          id: "org-key",
          label: "Organization API key",
          holder: "org",
          method: { type: "secrets" },
          fields: [
            { key: "tenant", label: "Tenant", kind: "setup", scope: "install", input: "text", header: "X-Tenant" },
            { key: "api_key", label: "API key", kind: "plugin_secret", scope: "install", input: "password", header: "X-Api-Key" },
          ],
        },
      ],
    },
  },
};

const declaration: DataDeclaration = {
  dataSets: [
    { id: "orders", title: "Orders", fields: [{ name: "id", type: "string" }, { name: "customer_id", type: "string" }] },
    { id: "customers", title: "Customers", fields: [{ name: "id", type: "string" }] },
  ],
  links: [{ from: { dataSet: "orders", field: "customer_id" }, to: { dataSet: "customers", field: "id" } }],
};

const credentialHeaders = { "X-Tenant": "meridian", "X-Api-Key": "secret-key" };

let futurityKey: CryptoKey;
let jwks: ReturnType<typeof Bun.serve>;
let issuers: { issuer: string; jwksUrl: string }[];

beforeAll(async () => {
  const { privateKey, publicKey } = await generateKeyPair("ES256");
  futurityKey = privateKey;
  const jwk = { ...(await exportJWK(publicKey)), kid: "futurity-1", alg: "ES256", use: "sig" };
  jwks = Bun.serve({ port: 0, fetch: () => Response.json({ keys: [jwk] }) });
  issuers = [{ issuer: ISSUER, jwksUrl: `http://localhost:${jwks.port}/oauth/jwks` }];
});

afterAll(() => {
  jwks.stop(true);
});

async function identityToken(): Promise<string> {
  const now = Math.floor(Date.now() / 1000);
  return await new SignJWT({ org_id: "org-1", holder: "org", credential_option: "org-key" })
    .setProtectedHeader({ alg: "ES256", kid: "futurity-1" })
    .setIssuer(ISSUER)
    .setAudience(REMOTE)
    .setSubject("user-1")
    .setIssuedAt(now)
    .setExpirationTime(now + 300)
    .setJti(crypto.randomUUID())
    .sign(futurityKey);
}

const clients: Client[] = [];

afterEach(async () => {
  await Promise.all(clients.splice(0).map((client) => client.close()));
});

async function connect(app: McpApp<FuturityIdentity>): Promise<{ client: Client; sessionId: string }> {
  const client = new Client({ name: "futurity", version: "1.0.0" });
  clients.push(client);
  const transport = new StreamableHTTPClientTransport(new URL(REMOTE), {
    requestInit: { headers: { Authorization: `Bearer ${await identityToken()}`, ...credentialHeaders } },
    fetch: (url, init) => app.fetch(new Request(url.toString(), init)),
  });
  await client.connect(transport);
  return { client, sessionId: transport.sessionId! };
}

function readRequest(sessionId: string, headers: Record<string, string>): Request {
  return new Request(REMOTE, {
    method: "POST",
    headers: { "Content-Type": "application/json", Accept: "application/json, text/event-stream", "mcp-session-id": sessionId, ...headers },
    body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "resources/read", params: { uri: DATA_SETS_URI } }),
  });
}

describe("Data sets served as a resource", () => {
  test("a plugin with fixed data sets lists the data sets resource and serves the declaration as JSON", async () => {
    const app = mcp({ manifest, futurity: { issuers } }).dataSets(declaration);
    const { client } = await connect(app);

    const listed = await client.listResources();
    const read = await client.readResource({ uri: DATA_SETS_URI });

    expect(listed.resources).toEqual([expect.objectContaining({ uri: DATA_SETS_URI, mimeType: "application/json" })]);
    expect(read.contents).toEqual([{ uri: DATA_SETS_URI, mimeType: "application/json", text: JSON.stringify(declaration) }]);
  });

  test("a dynamic source receives the same caller and credentials as a tool handler and its result is served", async () => {
    const seen: Record<string, unknown> = {};
    const app = mcp({ manifest, futurity: { issuers } })
      .tool("whoami", { output: z.looseObject({}), handler: (_input, { signal, ...caller }) => (seen.tool = caller) })
      .dataSets(({ signal, ...caller }) => {
        seen.dataSets = caller;
        return { dataSets: [{ id: `${caller.credentials.tenant}_orders`, title: "Orders", fields: [{ name: "id", type: "string" }] }] };
      });
    const { client } = await connect(app);

    await client.callTool({ name: "whoami" });
    const read = await client.readResource({ uri: DATA_SETS_URI });

    expect(seen.dataSets).toEqual(seen.tool);
    expect(seen.dataSets).toMatchObject({ org: { id: "org-1" }, user: { id: "user-1" }, credentials: { tenant: "meridian", api_key: "secret-key" } });
    expect(JSON.parse((read.contents[0] as { text: string }).text).dataSets[0].id).toBe("meridian_orders");
  });

  test("a dynamic source that returns an invalid declaration answers the read with an error naming the problem", async () => {
    const app = mcp({ manifest, futurity: { issuers } }).dataSets(() => ({
      dataSets: [{ id: "dbo.Orders", title: "Orders", fields: [{ name: "id", type: "string" }] }],
    }));
    const { client } = await connect(app);

    const read = client.readResource({ uri: DATA_SETS_URI });

    await expect(read).rejects.toThrow(/Invalid data sets:[\s\S]*must start with a letter[\s\S]*at dataSets\[0\]\.id/);
  });

  test("a fixed declaration that breaks a rule fails when the plugin starts", () => {
    const app = mcp({ manifest, futurity: { issuers } });

    const register = () => app.dataSets({ dataSets: [{ id: "orders", title: "Orders", fields: [] }] });

    expect(register).toThrow(/declare at least one field[\s\S]*at dataSets\[0\]\.fields/);
  });

  test("a read without a Futurity identity token is refused while the same read with one is answered", async () => {
    let reads = 0;
    const app = mcp({ manifest, futurity: { issuers } }).dataSets(() => (reads++, declaration));
    const { sessionId } = await connect(app);

    const anonymous = await app.fetch(readRequest(sessionId, credentialHeaders));
    const identified = await app.fetch(readRequest(sessionId, { Authorization: `Bearer ${await identityToken()}`, ...credentialHeaders }));

    expect(anonymous.status).toBe(401);
    expect(identified.status).toBe(200);
    expect(await identified.text()).toContain('\\"customers\\"');
    expect(reads).toBe(1);
  });

  test("a plugin that serves no data sets lists no data sets resource", async () => {
    const app = mcp({ manifest, futurity: { issuers } }).resource("meridian://status", { fetch: () => ({ ok: true }) });
    const { client } = await connect(app);

    const listed = await client.listResources();

    expect(listed.resources.map((resource) => resource.uri)).toEqual(["meridian://status"]);
  });

  test("data sets written under the manifest's retired work.futurity/data key are dropped from the served manifest", async () => {
    const legacy = { ...manifest, _meta: { ...manifest._meta, "work.futurity/data": declaration } };
    const app = mcp({ manifest: legacy, futurity: { issuers } });

    const response = await app.fetch(new Request("http://localhost/.well-known/futurity/plugin"));

    const served = (await response.json()) as { _meta: Record<string, unknown> };
    expect(Object.keys(served._meta)).toEqual([FUTURITY_META_KEY]);
  });
});
