/** Every rule ID the linter can emit (plus the engine's PARSE note). Used to
 *  validate --ignore so a typo fails loudly instead of silently ignoring nothing.
 *  test/ci-options.test.ts checks this list against the rule sources. */
export const KNOWN_RULE_IDS: readonly string[] = [
  "FUNC001", "FUNC002",
  "MV3001", "MV3002", "MV3003", "MV3004", "MV3005",
  "OBF001",
  "PARSE",
  "PERM001", "PERM002", "PERM003", "PERM004", "PERM005",
  "PKG001", "PKG002", "PKG003",
  "SEC001",
];
