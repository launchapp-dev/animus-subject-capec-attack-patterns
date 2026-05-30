import { unzipSync } from "fflate";
import { XMLParser } from "fast-xml-parser";
import { definePlugin, PluginKind, type Subject, type SubjectBackend, type SubjectListParams, type SubjectStatus } from "@launchapp-dev/animus-plugin-sdk";

const NAME = "animus-subject-capec-attack-patterns";
const VERSION = "0.1.0";
const SUBJECT_KIND = "capec.attack_pattern";
const DEFAULT_DATA_URL = "https://capec.mitre.org/data/xml/views/2000.xml.zip";
const DEFAULT_LIMIT = 50;
const MAX_LIMIT = 200;

interface Config {
  dataUrl: string;
  capecId?: string;
  abstraction?: string;
  status?: string;
  severity?: string;
  query?: string;
  includeDeprecated: boolean;
  limit: number;
}

interface CapecWeakness {
  CWE_ID?: string | number;
}

interface CapecTaxonomyMapping {
  Taxonomy_Name?: string;
  Entry_ID?: unknown;
  Entry_Name?: unknown;
}

interface CapecModification {
  Modification_Date?: unknown;
  Modification_Comment?: unknown;
}

interface CapecSubmission {
  Submission_Date?: unknown;
}

interface CapecAttackPattern {
  ID?: string | number;
  Name?: string;
  Abstraction?: string;
  Status?: string;
  Description?: unknown;
  Likelihood_Of_Attack?: unknown;
  Typical_Severity?: unknown;
  Related_Weaknesses?: { Related_Weakness?: CapecWeakness | CapecWeakness[] };
  Taxonomy_Mappings?: { Taxonomy_Mapping?: CapecTaxonomyMapping | CapecTaxonomyMapping[] };
  Prerequisites?: unknown;
  Skills_Required?: unknown;
  Resources_Required?: unknown;
  Consequences?: unknown;
  Mitigations?: unknown;
  Example_Instances?: unknown;
  Content_History?: {
    Submission?: CapecSubmission | CapecSubmission[];
    Modification?: CapecModification | CapecModification[];
  };
  [key: string]: unknown;
}

interface CapecCatalog {
  Attack_Pattern_Catalog?: {
    Name?: string;
    Version?: string;
    Date?: string;
    Attack_Patterns?: {
      Attack_Pattern?: CapecAttackPattern | CapecAttackPattern[];
    };
  };
}

function optionalEnv(name: string): string | undefined {
  const raw = process.env[name]?.trim();
  return raw === "" ? undefined : raw;
}

function readPositiveInt(raw: string | undefined, fallback: number, max: number): number {
  if (!raw) return fallback;
  const value = Number.parseInt(raw, 10);
  if (!Number.isFinite(value) || value < 1) return fallback;
  return Math.min(value, max);
}

function readBoolean(raw: string | undefined, fallback = false): boolean {
  if (!raw) return fallback;
  return ["1", "true", "yes", "on"].includes(raw.toLowerCase());
}

function readConfig(): Config {
  return {
    dataUrl: optionalEnv("CAPEC_DATA_URL") ?? DEFAULT_DATA_URL,
    capecId: optionalEnv("CAPEC_ID"),
    abstraction: optionalEnv("CAPEC_ABSTRACTION"),
    status: optionalEnv("CAPEC_STATUS"),
    severity: optionalEnv("CAPEC_SEVERITY"),
    query: optionalEnv("CAPEC_QUERY"),
    includeDeprecated: readBoolean(optionalEnv("CAPEC_INCLUDE_DEPRECATED"), false),
    limit: readPositiveInt(optionalEnv("CAPEC_LIMIT"), DEFAULT_LIMIT, MAX_LIMIT),
  };
}

function arrayOf<T>(value: T | T[] | undefined | null): T[] {
  if (value === undefined || value === null) return [];
  return Array.isArray(value) ? value : [value];
}

function textFrom(value: unknown): string | undefined {
  if (value === undefined || value === null) return undefined;
  if (typeof value === "string" || typeof value === "number" || typeof value === "boolean") return String(value);
  if (Array.isArray(value)) return value.map(textFrom).filter(Boolean).join(" ");
  if (typeof value === "object") {
    const record = value as Record<string, unknown>;
    const parts = [record["#text"], ...Object.entries(record).filter(([key]) => key !== "#text").map(([, child]) => textFrom(child))].filter(Boolean);
    return parts.join(" ");
  }
  return undefined;
}

function cleanText(value: unknown): string | undefined {
  const raw = textFrom(value);
  if (!raw) return undefined;
  const cleaned = raw
    .replace(/<[^>]*>/g, "")
    .replace(/&#x([0-9a-f]+);/gi, (_match, code: string) => String.fromCodePoint(Number.parseInt(code, 16)))
    .replace(/&#(\d+);/g, (_match, code: string) => String.fromCodePoint(Number.parseInt(code, 10)))
    .replace(/&apos;/g, "'")
    .replace(/&#039;/g, "'")
    .replace(/&quot;/g, '"')
    .replace(/&amp;/g, "&")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/\s+/g, " ")
    .trim();
  return cleaned || undefined;
}

function normalized(value: unknown, maxLength = 80): string | undefined {
  const label = cleanText(value)?.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "");
  return label ? label.slice(0, maxLength).replace(/-+$/g, "") : undefined;
}

function toIso(value: unknown, fallback = new Date().toISOString()): string {
  const raw = cleanText(value);
  if (!raw) return fallback;
  const normalizedDate = /^\d{4}-\d{2}-\d{2}$/.test(raw) ? `${raw}T00:00:00Z` : raw;
  const millis = Date.parse(normalizedDate);
  return Number.isFinite(millis) ? new Date(millis).toISOString() : fallback;
}

function numericCapecId(patternOrId: CapecAttackPattern | string | number): string {
  const raw = typeof patternOrId === "object" ? patternOrId.ID : patternOrId;
  const id = String(raw ?? "").trim().replace(/^CAPEC-/i, "");
  if (!/^\d+$/.test(id)) throw new Error(`expected CAPEC numeric id, got '${String(raw ?? "")}'`);
  return id;
}

function capecExternalId(patternOrId: CapecAttackPattern | string | number): string {
  return `CAPEC-${numericCapecId(patternOrId)}`;
}

function attackPatternSubjectId(patternOrId: CapecAttackPattern | string | number): string {
  return `${SUBJECT_KIND}:${capecExternalId(patternOrId)}`;
}

function parseAttackPatternSubjectId(id: string): string {
  const raw = id.startsWith(`${SUBJECT_KIND}:`) ? id.slice(`${SUBJECT_KIND}:`.length) : id;
  return capecExternalId(raw);
}

function capecUrl(patternOrId: CapecAttackPattern | string | number): string {
  return `https://capec.mitre.org/data/definitions/${numericCapecId(patternOrId)}.html`;
}

function nativeStatus(pattern: CapecAttackPattern): string {
  return normalized(pattern.Status, 40) ?? "unknown";
}

function statusFromPattern(pattern: CapecAttackPattern): SubjectStatus {
  return nativeStatus(pattern) === "deprecated" ? "cancelled" : "ready";
}

function priorityFromPattern(pattern: CapecAttackPattern): number {
  if (nativeStatus(pattern) === "deprecated") return 1;
  const severity = normalized(pattern.Typical_Severity);
  if (severity === "very-high") return 5;
  if (severity === "high") return 4;
  if (severity === "medium") return 3;
  if (severity === "low") return 2;
  return 3;
}

function relatedWeaknesses(pattern: CapecAttackPattern): string[] {
  return arrayOf(pattern.Related_Weaknesses?.Related_Weakness)
    .map((weakness) => weakness.CWE_ID)
    .filter((id): id is string | number => id !== undefined && id !== null)
    .map((id) => `CWE-${String(id).replace(/^CWE-/i, "")}`);
}

function taxonomyMappings(pattern: CapecAttackPattern): Array<{ taxonomy_name?: string; entry_id?: string; entry_name?: string }> {
  return arrayOf(pattern.Taxonomy_Mappings?.Taxonomy_Mapping).map((mapping) => ({
    taxonomy_name: cleanText(mapping.Taxonomy_Name),
    entry_id: cleanText(mapping.Entry_ID),
    entry_name: cleanText(mapping.Entry_Name),
  }));
}

function lastModified(pattern: CapecAttackPattern): string | undefined {
  const modifications = arrayOf(pattern.Content_History?.Modification);
  const dates = modifications.map((modification) => cleanText(modification.Modification_Date)).filter((date): date is string => Boolean(date));
  return dates.sort().at(-1);
}

function submittedAt(pattern: CapecAttackPattern): string | undefined {
  return cleanText(arrayOf(pattern.Content_History?.Submission)[0]?.Submission_Date);
}

function labelsFromPattern(pattern: CapecAttackPattern): string[] {
  const labels = new Set<string>(["capec", "attack-pattern", capecExternalId(pattern), nativeStatus(pattern)]);
  const abstraction = normalized(pattern.Abstraction);
  if (abstraction) labels.add(`abstraction:${abstraction}`);
  const severity = normalized(pattern.Typical_Severity);
  if (severity) labels.add(`severity:${severity}`);
  const likelihood = normalized(pattern.Likelihood_Of_Attack);
  if (likelihood) labels.add(`likelihood:${likelihood}`);
  for (const weakness of relatedWeaknesses(pattern)) labels.add(`cwe:${weakness}`);
  for (const mapping of taxonomyMappings(pattern)) {
    const taxonomy = normalized(mapping.taxonomy_name);
    const entryId = mapping.entry_id;
    if (taxonomy) labels.add(`taxonomy:${taxonomy}`);
    if (taxonomy && entryId) labels.add(`${taxonomy}:${entryId}`);
  }
  return [...labels];
}

function subjectFromPattern(config: Pick<Config, "dataUrl">, pattern: CapecAttackPattern, fetchedAt = new Date().toISOString()): Subject {
  const updatedAt = toIso(lastModified(pattern) ?? submittedAt(pattern), fetchedAt);
  return {
    id: attackPatternSubjectId(pattern),
    kind: SUBJECT_KIND,
    title: `${capecExternalId(pattern)}: ${pattern.Name ?? "Unnamed CAPEC attack pattern"}`,
    description: cleanText(pattern.Description) ?? `CAPEC attack pattern ${capecExternalId(pattern)}`,
    status: statusFromPattern(pattern),
    created_at: toIso(submittedAt(pattern), updatedAt),
    updated_at: updatedAt,
    labels: labelsFromPattern(pattern),
    assignee: undefined,
    url: capecUrl(pattern),
    native_status: nativeStatus(pattern),
    priority: priorityFromPattern(pattern),
    custom: {
      capec_id: capecExternalId(pattern),
      numeric_id: numericCapecId(pattern),
      name: pattern.Name,
      abstraction: pattern.Abstraction,
      capec_status: pattern.Status,
      likelihood_of_attack: cleanText(pattern.Likelihood_Of_Attack),
      typical_severity: cleanText(pattern.Typical_Severity),
      related_weaknesses: relatedWeaknesses(pattern),
      taxonomy_mappings: taxonomyMappings(pattern),
      prerequisites: cleanText(pattern.Prerequisites),
      skills_required: cleanText(pattern.Skills_Required),
      resources_required: cleanText(pattern.Resources_Required),
      consequences: cleanText(pattern.Consequences),
      mitigations: cleanText(pattern.Mitigations),
      examples: cleanText(pattern.Example_Instances),
      data_url: config.dataUrl,
      raw: pattern,
    },
  };
}

function matchesConfiguredFilters(config: Config, pattern: CapecAttackPattern): boolean {
  if (!config.includeDeprecated && nativeStatus(pattern) === "deprecated") return false;
  if (config.capecId && capecExternalId(pattern).toLowerCase() !== capecExternalId(config.capecId).toLowerCase()) return false;
  if (config.abstraction && !cleanText(pattern.Abstraction)?.toLowerCase().includes(config.abstraction.toLowerCase())) return false;
  if (config.status && nativeStatus(pattern) !== normalized(config.status)) return false;
  if (config.severity && !cleanText(pattern.Typical_Severity)?.toLowerCase().includes(config.severity.toLowerCase())) return false;
  if (config.query) {
    const needle = config.query.toLowerCase();
    const haystack = [
      capecExternalId(pattern),
      pattern.Name,
      pattern.Abstraction,
      pattern.Status,
      cleanText(pattern.Description),
      cleanText(pattern.Likelihood_Of_Attack),
      cleanText(pattern.Typical_Severity),
      ...relatedWeaknesses(pattern),
      ...taxonomyMappings(pattern).flatMap((mapping) => [mapping.taxonomy_name, mapping.entry_id, mapping.entry_name]),
    ].join(" ").toLowerCase();
    if (!haystack.includes(needle)) return false;
  }
  return true;
}

function matchesFilters(config: Config, pattern: CapecAttackPattern, params: SubjectListParams): boolean {
  if (!matchesConfiguredFilters(config, pattern)) return false;
  const subject = subjectFromPattern(config, pattern);
  if (params.status && params.status.length > 0 && !params.status.includes(subject.status)) return false;
  if (params.assignee && params.assignee.length > 0 && (!subject.assignee || !params.assignee.includes(subject.assignee))) return false;
  const labels = new Set(subject.labels ?? []);
  if (params.labels_all && !params.labels_all.every((label) => labels.has(label))) return false;
  if (params.labels_any && params.labels_any.length > 0 && !params.labels_any.some((label) => labels.has(label))) return false;
  if (params.updated_since && new Date(subject.updated_at) < new Date(params.updated_since)) return false;
  return true;
}

function sortPatterns(patterns: CapecAttackPattern[]): CapecAttackPattern[] {
  return [...patterns].sort((left, right) => Number(numericCapecId(left)) - Number(numericCapecId(right)));
}

function listWindow<T>(items: T[], params: SubjectListParams, fallbackLimit: number): { items: T[]; nextCursor: string | null } {
  const offset = params.cursor ? Math.max(0, Number.parseInt(params.cursor, 10) || 0) : 0;
  const requestedLimit = params.limit && Number.isFinite(params.limit) && params.limit > 0 ? Math.trunc(params.limit) : fallbackLimit;
  const limit = Math.min(requestedLimit, fallbackLimit);
  const page = items.slice(offset, offset + limit);
  const nextOffset = offset + page.length;
  return { items: page, nextCursor: nextOffset < items.length ? String(nextOffset) : null };
}

function extractXmlFromZip(zipBytes: Uint8Array): string {
  const files = unzipSync(zipBytes);
  const xmlName = Object.keys(files).find((name) => name.endsWith(".xml"));
  if (!xmlName) throw new Error("CAPEC zip did not contain an XML file");
  return new TextDecoder().decode(files[xmlName]);
}

function parseCatalogXml(xml: string): CapecCatalog {
  const parser = new XMLParser({
    ignoreAttributes: false,
    attributeNamePrefix: "",
    removeNSPrefix: true,
    textNodeName: "#text",
    parseAttributeValue: false,
    parseTagValue: false,
  });
  return parser.parse(xml) as CapecCatalog;
}

function patternsFromCatalog(catalog: CapecCatalog): CapecAttackPattern[] {
  return arrayOf(catalog.Attack_Pattern_Catalog?.Attack_Patterns?.Attack_Pattern);
}

class CapecAttackPatternsClient {
  constructor(private readonly config: Config) {}

  async requestPatterns(): Promise<CapecAttackPattern[]> {
    const response = await fetch(this.config.dataUrl, {
      headers: {
        Accept: "application/zip, application/xml;q=0.9, */*;q=0.1",
        "User-Agent": `${NAME}/${VERSION} (https://github.com/launchapp-dev/${NAME})`,
      },
    });
    const bytes = new Uint8Array(await response.arrayBuffer());
    if (!response.ok) {
      const text = new TextDecoder().decode(bytes.slice(0, 500));
      throw new Error(`CAPEC data ${response.status} ${response.statusText}: ${text}`);
    }
    const xml = extractXmlFromZip(bytes);
    return sortPatterns(patternsFromCatalog(parseCatalogXml(xml)));
  }

  async list(): Promise<CapecAttackPattern[]> {
    return (await this.requestPatterns()).filter((pattern) => matchesConfiguredFilters(this.config, pattern));
  }

  async get(id: string): Promise<CapecAttackPattern> {
    const requested = numericCapecId(parseAttackPatternSubjectId(id));
    const pattern = (await this.requestPatterns()).find((candidate) => numericCapecId(candidate) === requested);
    if (!pattern) throw new Error(`CAPEC attack pattern not found: ${id}`);
    return pattern;
  }
}

function buildBackend(): SubjectBackend {
  let cached: { client: CapecAttackPatternsClient; config: Config } | null = null;
  const runtime = (): { client: CapecAttackPatternsClient; config: Config } => {
    if (!cached) {
      const config = readConfig();
      cached = { client: new CapecAttackPatternsClient(config), config };
    }
    return cached;
  };
  return {
    async list(params) {
      const { client, config } = runtime();
      const patterns = (await client.list()).filter((pattern) => matchesFilters(config, pattern, params));
      const page = listWindow(patterns, params, config.limit);
      return {
        subjects: page.items.map((pattern) => subjectFromPattern(config, pattern)),
        next_cursor: page.nextCursor,
        fetched_at: new Date().toISOString(),
      };
    },
    async get(params) {
      const { client, config } = runtime();
      return subjectFromPattern(config, await client.get(params.id));
    },
    schema() {
      return {
        kinds: [SUBJECT_KIND],
        status_values: ["ready", "in-progress", "blocked", "done", "cancelled"],
        supports_watch: false,
        supports_create: false,
        supports_pagination: true,
        native_status_values: ["draft", "stable", "deprecated", "unknown"],
        status_dispatch_hints: [
          { native_status: "draft", status: "ready" },
          { native_status: "stable", status: "ready" },
          { native_status: "deprecated", status: "cancelled" },
          { native_status: "unknown", status: "ready" },
        ],
        custom_fields: [
          "capec_id",
          "numeric_id",
          "name",
          "abstraction",
          "capec_status",
          "likelihood_of_attack",
          "typical_severity",
          "related_weaknesses",
          "taxonomy_mappings",
          "prerequisites",
          "skills_required",
          "resources_required",
          "consequences",
          "mitigations",
          "examples",
          "data_url",
          "raw",
        ],
      };
    },
    async health() {
      try {
        const { client } = runtime();
        await client.list();
        return { status: "healthy", uptime_ms: null, memory_usage_bytes: null, last_error: null };
      } catch (err) {
        return { status: "unhealthy", uptime_ms: null, memory_usage_bytes: null, last_error: String(err) };
      }
    },
  };
}

export {
  CapecAttackPatternsClient,
  attackPatternSubjectId,
  capecExternalId,
  capecUrl,
  cleanText,
  extractXmlFromZip,
  labelsFromPattern,
  listWindow,
  matchesConfiguredFilters,
  matchesFilters,
  nativeStatus,
  parseAttackPatternSubjectId,
  parseCatalogXml,
  patternsFromCatalog,
  priorityFromPattern,
  relatedWeaknesses,
  statusFromPattern,
  subjectFromPattern,
  taxonomyMappings,
  toIso,
};

const plugin = definePlugin({
  kind: PluginKind.SubjectBackend,
  name: NAME,
  version: VERSION,
  description: "CAPEC attack patterns subject backend plugin for Animus",
  subject_kinds: [SUBJECT_KIND],
  env_required: [
    { name: "CAPEC_DATA_URL", description: `Optional CAPEC comprehensive dictionary XML zip URL. Defaults to ${DEFAULT_DATA_URL}.`, required: false },
    { name: "CAPEC_ID", description: "Optional CAPEC id filter such as CAPEC-1 or 1.", required: false },
    { name: "CAPEC_ABSTRACTION", description: "Optional abstraction filter such as Meta, Standard, or Detailed.", required: false },
    { name: "CAPEC_STATUS", description: "Optional native status filter such as Draft, Stable, or Deprecated.", required: false },
    { name: "CAPEC_SEVERITY", description: "Optional severity filter such as Low, Medium, or High.", required: false },
    { name: "CAPEC_QUERY", description: "Optional local text query applied to attack pattern metadata.", required: false },
    { name: "CAPEC_INCLUDE_DEPRECATED", description: "Set to true to include deprecated CAPEC entries. Defaults to false.", required: false },
    { name: "CAPEC_LIMIT", description: `Optional list page size from 1 to ${MAX_LIMIT}. Defaults to ${DEFAULT_LIMIT}.`, required: false },
  ],
  impl: buildBackend(),
});

function isDirectRun(): boolean {
  const entry = process.argv[1] ?? "";
  return entry.endsWith("index.cjs") || entry.endsWith("index.js") || entry.endsWith(NAME);
}

if (isDirectRun()) {
  plugin.run().catch((err) => {
    process.stderr.write(`[${NAME}] fatal: ${String(err)}\n`);
    process.exit(1);
  });
}
