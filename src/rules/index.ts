import type { ExtensionModel, Finding, Rule } from "../engine/model.js";
import { SEVERITY_RANK } from "../engine/verdict.js";
import { permissionRules } from "./permissions.js";
import { mv3Rules } from "./mv3.js";
import { fileRules } from "./files.js";
import { securityRules } from "./security.js";
import { obfuscationRules } from "./obfuscation.js";
import { packageRules } from "./package.js";
import { listingRules } from "./listing.js";
import { dnrRules } from "./dnr.js";
import { localeRules } from "./locales.js";
import { privacyRules } from "./privacy.js";
import { assetRules } from "./assets.js";
import { compatRules } from "./compat.js";
import { webStoreApi } from "./webstore-api.js";

export const allRules: Rule[] = [...permissionRules, ...mv3Rules, ...fileRules, ...securityRules, ...obfuscationRules, ...packageRules, ...listingRules, ...dnrRules, ...localeRules, ...privacyRules, ...assetRules, ...compatRules, webStoreApi];

/** Run every rule and return all findings, ordered reject → fix → info. */
export function runRules(model: ExtensionModel): Finding[] {
  const findings = allRules.flatMap((rule) => rule(model));
  return findings.sort((a, b) => SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity]);
}
