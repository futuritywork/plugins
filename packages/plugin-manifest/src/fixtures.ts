import { FUTURITY_META_KEY, type CredentialField, type CredentialOption, type PluginManifestInput } from "./schema";
import type { DataDeclaration } from "./data-sets";
import { parsePluginManifest } from "./parse";

export function field(overrides: Partial<CredentialField> = {}): CredentialField {
  return { key: "tenant", label: "Tenant", kind: "setup", scope: "install", input: "text", header: "X-Tenant", ...overrides };
}

export function option(overrides: Partial<CredentialOption> = {}): CredentialOption {
  return { id: "default", label: "Default", holder: "none", method: { type: "none" }, fields: [], ...overrides };
}

export function manifest(credentials: CredentialOption[] = [option()], overrides: Partial<PluginManifestInput> = {}): PluginManifestInput {
  return {
    name: "work.futurity/esb",
    title: "ESB",
    description: "Sales and inventory from ESB Core",
    version: "1.0.0",
    remotes: [{ type: "streamable-http", url: "https://esb.example.com/mcp" }],
    _meta: {
      [FUTURITY_META_KEY]: { specVersion: 5, developer: { email: "dev@example.com" }, credentials },
    },
    ...overrides,
  };
}

/** The readable errors for a manifest, empty when it is valid. */
export function problems(value: unknown, development = false): string[] {
  const result = parsePluginManifest(value, { development });
  return result.success ? [] : result.errors;
}

/** An invented order desk: orders and customers, with one link. */
export function meridianData(): DataDeclaration {
  return {
    dataSets: [
      {
        id: "orders",
        title: "Orders",
        description: "Sales orders taken at the Meridian order desk",
        fields: [
          { name: "id", type: "string" },
          { name: "customer_id", type: "string" },
          { name: "placed_at", type: "datetime" },
          { name: "total", type: "decimal", description: "Order total in the order's currency" },
        ],
      },
      {
        id: "customers",
        title: "Customers",
        fields: [
          { name: "id", type: "string" },
          { name: "name", type: "string" },
        ],
      },
    ],
    links: [{ from: { dataSet: "orders", field: "customer_id" }, to: { dataSet: "customers", field: "id" } }],
  };
}
