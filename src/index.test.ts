import { zipSync } from "fflate";
import { describe, expect, it } from "vitest";
import {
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
} from "./index";

const config = {
  dataUrl: "https://capec.mitre.org/data/xml/views/2000.xml.zip",
  includeDeprecated: false,
  limit: 50,
};

const pattern = {
  ID: "1",
  Name: "Accessing Functionality Not Properly Constrained by ACLs",
  Abstraction: "Standard",
  Status: "Draft",
  Description: "In applications, access to functionality is mitigated by an authorization framework.",
  Likelihood_Of_Attack: "High",
  Typical_Severity: "High",
  Related_Weaknesses: {
    Related_Weakness: [{ CWE_ID: "276" }, { CWE_ID: "285" }],
  },
  Taxonomy_Mappings: {
    Taxonomy_Mapping: {
      Taxonomy_Name: "ATTACK",
      Entry_ID: "1574.010",
      Entry_Name: "Hijack Execution Flow: Services File Permissions Weakness",
    },
  },
  Prerequisites: { Prerequisite: ["The application must be navigable."] },
  Mitigations: { Mitigation: { p: ["Apply least privilege.", "Deny by default."] } },
  Content_History: {
    Submission: { Submission_Date: "2014-06-23" },
    Modification: [{ Modification_Date: "2017-05-01" }, { Modification_Date: "2023-01-24" }],
  },
};

const sampleXml = `<?xml version="1.0" encoding="UTF-8"?>
<Attack_Pattern_Catalog xmlns="http://capec.mitre.org/capec-3" Name="VIEW LIST: CAPEC-2000" Version="3.9" Date="2023-01-24">
  <Attack_Patterns>
    <Attack_Pattern ID="1" Name="Accessing Functionality Not Properly Constrained by ACLs" Abstraction="Standard" Status="Draft">
      <Description>In applications, access to functionality is mitigated by an authorization framework.</Description>
      <Likelihood_Of_Attack>High</Likelihood_Of_Attack>
      <Typical_Severity>High</Typical_Severity>
      <Related_Weaknesses><Related_Weakness CWE_ID="276"/></Related_Weaknesses>
    </Attack_Pattern>
  </Attack_Patterns>
</Attack_Pattern_Catalog>`;

describe("CAPEC attack pattern helpers", () => {
  it("cleans text and builds ids", () => {
    expect(cleanText({ p: ["Apply <b>least</b> privilege &amp; deny by default."] })).toBe("Apply least privilege & deny by default.");
    expect(capecExternalId(pattern)).toBe("CAPEC-1");
    expect(attackPatternSubjectId(pattern)).toBe("capec.attack_pattern:CAPEC-1");
    expect(parseAttackPatternSubjectId("capec.attack_pattern:CAPEC-1")).toBe("CAPEC-1");
    expect(parseAttackPatternSubjectId("1")).toBe("CAPEC-1");
    expect(() => parseAttackPatternSubjectId("CAPEC-not-an-id")).toThrow(/expected CAPEC numeric id/);
    expect(capecUrl(pattern)).toBe("https://capec.mitre.org/data/definitions/1.html");
  });

  it("parses CAPEC XML from zip", () => {
    const zipped = zipSync({ "2000.xml": new TextEncoder().encode(sampleXml) });
    const xml = extractXmlFromZip(zipped);
    const patterns = patternsFromCatalog(parseCatalogXml(xml));
    expect(patterns).toHaveLength(1);
    expect(patterns[0]?.ID).toBe("1");
    expect(patterns[0]?.Name).toBe("Accessing Functionality Not Properly Constrained by ACLs");
  });

  it("maps status, priority, weakness, taxonomy, and labels", () => {
    expect(nativeStatus(pattern)).toBe("draft");
    expect(statusFromPattern(pattern)).toBe("ready");
    expect(statusFromPattern({ ...pattern, Status: "Deprecated" })).toBe("cancelled");
    expect(priorityFromPattern(pattern)).toBe(4);
    expect(priorityFromPattern({ ...pattern, Typical_Severity: "Low" })).toBe(2);
    expect(priorityFromPattern({ ...pattern, Status: "Deprecated" })).toBe(1);
    expect(relatedWeaknesses(pattern)).toEqual(["CWE-276", "CWE-285"]);
    expect(taxonomyMappings(pattern)).toEqual([
      {
        taxonomy_name: "ATTACK",
        entry_id: "1574.010",
        entry_name: "Hijack Execution Flow: Services File Permissions Weakness",
      },
    ]);
    expect(labelsFromPattern(pattern)).toEqual([
      "capec",
      "attack-pattern",
      "CAPEC-1",
      "draft",
      "abstraction:standard",
      "severity:high",
      "likelihood:high",
      "cwe:CWE-276",
      "cwe:CWE-285",
      "taxonomy:attack",
      "attack:1574.010",
    ]);
  });

  it("maps CAPEC patterns to Animus subjects", () => {
    const subject = subjectFromPattern(config, pattern, "2026-05-30T23:50:00.000Z");
    expect(subject.id).toBe("capec.attack_pattern:CAPEC-1");
    expect(subject.kind).toBe("capec.attack_pattern");
    expect(subject.title).toBe("CAPEC-1: Accessing Functionality Not Properly Constrained by ACLs");
    expect(subject.status).toBe("ready");
    expect(subject.native_status).toBe("draft");
    expect(subject.priority).toBe(4);
    expect(subject.created_at).toBe("2014-06-23T00:00:00.000Z");
    expect(subject.updated_at).toBe("2023-01-24T00:00:00.000Z");
    expect(subject.custom?.related_weaknesses).toEqual(["CWE-276", "CWE-285"]);
    expect(subject.custom?.mitigations).toBe("Apply least privilege. Deny by default.");
  });

  it("filters by config and list params", () => {
    expect(matchesConfiguredFilters(config, pattern)).toBe(true);
    expect(matchesConfiguredFilters({ ...config, capecId: "CAPEC-1" }, pattern)).toBe(true);
    expect(matchesConfiguredFilters({ ...config, abstraction: "standard" }, pattern)).toBe(true);
    expect(matchesConfiguredFilters({ ...config, status: "Draft" }, pattern)).toBe(true);
    expect(matchesConfiguredFilters({ ...config, severity: "high" }, pattern)).toBe(true);
    expect(matchesConfiguredFilters({ ...config, query: "authorization" }, pattern)).toBe(true);
    expect(matchesConfiguredFilters({ ...config, severity: "low" }, pattern)).toBe(false);
    expect(matchesConfiguredFilters({ ...config, includeDeprecated: false }, { ...pattern, Status: "Deprecated" })).toBe(false);
    expect(matchesConfiguredFilters({ ...config, includeDeprecated: true }, { ...pattern, Status: "Deprecated" })).toBe(true);
    expect(matchesFilters(config, pattern, { status: ["ready"] })).toBe(true);
    expect(matchesFilters(config, pattern, { labels_all: ["CAPEC-1", "severity:high"] })).toBe(true);
  });

  it("windows paginated lists and normalizes dates", () => {
    expect(listWindow([1, 2, 3, 4], { cursor: "1", limit: 2 }, 50)).toEqual({ items: [2, 3], nextCursor: "3" });
    expect(listWindow([1, 2, 3], {}, 2)).toEqual({ items: [1, 2], nextCursor: "2" });
    expect(toIso("2023-01-24")).toBe("2023-01-24T00:00:00.000Z");
  });
});
