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

// The owner as the server compares it, which is decoded, or '' when a rule
// cannot name it: an encoded name in a rule would match nothing.
function ownerName(folder: string) {
  try {
    const name = decodeURIComponent(folder);
    return /[@?#:*% /\\]/.test(name) ? '' : name;
  } catch {
    return '';
  }
}

// The host and first folder of an address a rule can name.
function parseSource(address: string) {
  try {
    const url = new URL(address);
    if (!['http:', 'https:', 'ssh:', 'git:'].includes(url.protocol) || !url.hostname) return null;
    const folders = url.pathname.split('/').filter(Boolean);
    return { host: url.hostname, owner: folders.length > 1 ? ownerName(folders[0]) : '' };
  } catch {
    return null;
  }
}

// Hosts of source repositories, on which the server applies an owner rule to
// every kind of source.
const CODE_HOSTS = ['github.com', 'gitlab.com', 'bitbucket.org'];

/**
 * What a rule about a finding could match: to deny, the package comes first;
 * to allow, the address it came from.
 */
export function choicesFor(d: Dependency, action: 'allow' | 'deny'): RuleChoice[] {
  // Only an exception for the advisory and the version lets a malicious package through.
  if (action === 'allow' && d.category === 'malicious') {
    return d.advisories.map((a) => ({
      label: `Exception for ${a.id} at version ${d.version}`,
      ecosystem: d.ecosystem, match_type: 'advisory', value: a.id, version: d.version,
    }));
  }

  const reach = action === 'allow' ? ', from any source' : '';
  const named = { ecosystem: d.ecosystem, match_type: 'package_exact', value: d.name };
  const byPackage: RuleChoice[] = [];
  if (d.version) byPackage.push({ ...named, label: `This package at version ${d.version}${reach}`, version: d.version });
  byPackage.push({ ...named, label: `This package at every version${reach}`, version: '' });

  // The narrowest first.
  const bySource: RuleChoice[] = [];
  const source = parseSource(d.source_url);
  if (source) {
    // An approval stays within the ecosystem of the finding; a denial does not.
    const any = { ecosystem: action === 'allow' ? d.ecosystem : '', version: '' };
    const below = d.source_type === 'registry' ? 'Every package at or below this address' : 'This address and what is below it';
    bySource.push({ ...any, label: below, match_type: 'url_prefix', value: d.source_url });
    // The server ignores an owner rule for a package from a private registry.
    const owned = d.source_type === 'git' || d.source_type === 'url' || d.ecosystem === 'go' ||
      CODE_HOSTS.includes(source.host.toLowerCase());
    if (source.owner && owned) {
      bySource.push({ ...any, label: `Every repository of ${source.owner} on ${source.host}`, match_type: 'git_owner', value: `${source.host}/${source.owner}` });
    }
    bySource.push({ ...any, label: `Everything from the host ${source.host}`, match_type: 'registry_host', value: source.host });
  }
  return action === 'allow' ? [...bySource, ...byPackage] : [...byPackage, ...bySource];
}

/**
 * The choice to fill in, or undefined when the admin has to pick. Approving a
 * registry package means either its name from any source or everything at an
 * address, and neither should happen unread. A git or download address stands
 * for one dependency, so it is filled in.
 */
export function presetChoice(d: Dependency, action: 'allow' | 'deny', choices: RuleChoice[]) {
  const oneThing = (d.source_type === 'git' || d.source_type === 'url') && choices[0]?.match_type === 'url_prefix';
  return action === 'deny' || d.category === 'malicious' || oneThing ? choices[0] : undefined;
}
