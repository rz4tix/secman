import type { Dependency, PolicyRule } from './types';

/** What the server takes when a rule is saved. */
export type RuleDraft = Pick<PolicyRule,
  'action' | 'ecosystem' | 'match_type' | 'value' | 'version' | 'project_id' | 'reason' | 'expires_at' | 'enabled'>;

/** Something a rule about one finding could match. */
export type RuleChoice = Pick<PolicyRule, 'ecosystem' | 'match_type' | 'value' | 'version'> & { label: string };

export const newRule: RuleDraft = {
  action: 'deny', ecosystem: '', match_type: 'package_exact', value: '', version: '',
  project_id: 0, reason: '', expires_at: null, enabled: true,
};

/** Exactly the fields of a draft: the server refuses any other. */
export const draftOf = (rule: RuleDraft): RuleDraft => ({
  action: rule.action, ecosystem: rule.ecosystem, match_type: rule.match_type, value: rule.value,
  version: rule.version, project_id: rule.project_id, reason: rule.reason, expires_at: rule.expires_at,
  enabled: rule.enabled,
});

/**
 * Why an allow rule would not change a finding, or null when one would. The
 * server lets a deny rule, a malicious package and an internal name on a public
 * registry outrank an allow rule.
 */
export function allowBlocked(d: Dependency): string | null {
  if (d.category === 'denied') return `To allow this, change deny rule #${d.rule_id} on the Policy page.`;
  if (d.category === 'malicious' && !d.version) {
    return 'An exception needs an exact version. Pin the version and scan again.';
  }
  if (d.category === 'dependency_confusion') {
    return 'An allow rule does not lift this. Fetch the package from your own registry, or change the internal name pattern.';
  }
  if ([d.source_url, ...d.extra_sources].includes('[unreadable address]')) {
    return 'No rule can approve an address that cannot be read. Correct it in the file.';
  }
  return null;
}

// The host and first folder of an address a rule can name.
function parseSource(address: string) {
  try {
    const url = new URL(address);
    if (!['http:', 'https:', 'ssh:', 'git:'].includes(url.protocol) || !url.hostname) return null;
    const folders = url.pathname.split('/').filter(Boolean);
    return { host: url.hostname, owner: folders.length > 1 ? folders[0] : '' };
  } catch {
    return null;
  }
}

/** What a rule about a finding could match, the narrowest first. */
export function choicesFor(d: Dependency, action: 'allow' | 'deny'): RuleChoice[] {
  // Only an exception for the advisory and the version lets a malicious package through.
  if (action === 'allow' && d.category === 'malicious') {
    return d.advisories.map((a) => ({
      label: `Exception for ${a.id} at version ${d.version}`,
      ecosystem: d.ecosystem, match_type: 'advisory', value: a.id, version: d.version,
    }));
  }

  const choices: RuleChoice[] = [];
  const named = { ecosystem: d.ecosystem, match_type: 'package_exact', value: d.name };
  if (d.version) choices.push({ ...named, label: `This package at version ${d.version}`, version: d.version });
  choices.push({ ...named, label: 'This package at every version', version: '' });

  const source = parseSource(d.source_url);
  if (source) {
    const anywhere = { ecosystem: '', version: '' };
    choices.push({ ...anywhere, label: `Everything from the host ${source.host}`, match_type: 'registry_host', value: source.host });
    if (source.owner) {
      choices.push({ ...anywhere, label: `Every repository of ${source.owner} on ${source.host}`, match_type: 'git_owner', value: `${source.host}/${source.owner}` });
    }
    choices.push({ ...anywhere, label: 'This address and what is below it', match_type: 'url_prefix', value: d.source_url });
  }
  return choices;
}
