import { render, screen } from '@testing-library/react';
import { App } from '../../../app/App';
import type { Session } from '../../../shared/session/session';
import { visibleSettings } from '../../../shared/settings-layout/SettingsLayout';
import { cleanUrl, urlError } from './ApplicationUrlPage';
import { organisationNameError, shortenMessage } from './GeneralSettingsPage';
import { countLine, integrityText } from './LogsPage';
import { firstInvalidLine, timeZoneOptions } from './settingsApi';

function session(permissions: string[], deployment: Partial<Session['deployment']> = {}): Session {
  return {
    user: { id: '00000000-0000-4000-8000-000000000001', displayName: 'Ann Lee', login: 'ann.lee@corp.example.com', email: null, kind: 'local', builtIn: false, recoveryCodesLeft: 10 },
    tenant: { id: '00000000-0000-4000-8000-000000000002', name: 'Example Ltd' },
    roles: [],
    permissions: ['core.home.view', ...permissions],
    modules: [],
    features: [],
    licence: { status: 'active', validTo: null, graceEndsOn: null, daysRemaining: null, readOnly: false, overMetrics: [] },
    deployment: { profile: 'self_hosted', primaryTenant: true, multiTenant: false, ...deployment },
    settings: { organisationName: 'Example Ltd', timeZone: 'Europe/London', dashboardRefreshMinutes: 15, aiEnabled: false, idleTimeoutMinutes: 30 },
    session: { expiresAt: null, secondFactorVerifiedAt: null },
    csrfToken: 'token',
    productVersion: '1.0.0',
  };
}

describe('the settings navigation (core.md §8.3)', () => {
  it('shows a Platform admin every built section, in order', () => {
    expect(visibleSettings(session(['core.settings.view', 'core.users.view', 'core.audit_log.view'])).map((i) => i.label)).toEqual([
      'General settings',
      'Role management',
      'Logs',
      'Application URL',
    ]);
  });

  it('shows an Analyst nothing at M1 (Exported files arrives at M3)', () => {
    expect(visibleSettings(session(['core.jobs.view']))).toEqual([]);
  });

  it('TC-SETTINGS-APPLICATION-URL-10 has no Application URL in SaaS', () => {
    expect(visibleSettings(session(['core.settings.view'], { profile: 'saas' })).map((i) => i.value)).not.toContain('application-url');
  });

  it('TC-SETTINGS-GENERAL-08 shows "You don\'t have access to this page" to an Analyst', async () => {
    vi.stubGlobal('fetch', async () => new Response(JSON.stringify(session(['core.jobs.view'])), { status: 200, headers: { 'Content-Type': 'application/json' } }));
    render(<App initialPath="/settings/general" />);

    expect(await screen.findByText("You don't have access to this page")).toBeInTheDocument();
    vi.unstubAllGlobals();
  });
});

describe('General settings (settings-general.md)', () => {
  it('TC-SETTINGS-GENERAL-03 requires an organisation name of 1 to 100 characters', () => {
    expect(organisationNameError('   ')).toBe("Enter the organisation's name.");
    expect(organisationNameError('x'.repeat(101))).toBe("Enter the organisation's name.");
    expect(organisationNameError('Example Ltd')).toBeNull();
  });

  it('TC-SETTINGS-GENERAL-04 names the data and the new period when a retention is shortened', () => {
    const saved = { organisationName: 'A', timeZone: 'Etc/UTC', auditEventsMonths: 12, auditLogMonths: 24 };
    expect(shortenMessage(saved, { ...saved, auditEventsMonths: 6 })).toBe('Audit events older than 6 months will be deleted permanently at the next nightly run.');
    expect(shortenMessage(saved, { ...saved, auditEventsMonths: 24 })).toBeNull();
    expect(shortenMessage(saved, { ...saved, auditEventsMonths: 6, auditLogMonths: 12 })).toContain('Platform audit log entries older than 1 year');
  });

  it('TC-SETTINGS-GENERAL-10 reports the invalid allow-list line by number', () => {
    expect(firstInvalidLine('203.0.113.0/24\n2001:db8::/32\nnot-an-address')).toBe(3);
    expect(firstInvalidLine('203.0.113.0/24\n\n2001:db8::/32')).toBeNull();
    expect(firstInvalidLine('192.0.2.1/33')).toBe(1);
  });

  it('lists the time zones ordered by offset, labelled with it', () => {
    const zones = timeZoneOptions(new Date('2026-11-25T12:00:00Z'));
    const kolkata = zones.find((z) => z.value === 'Asia/Kolkata');
    expect(kolkata?.label).toBe('(UTC+05:30) Asia/Kolkata');
    expect(zones.findIndex((z) => z.value === 'America/New_York')).toBeLessThan(zones.findIndex((z) => z.value === 'Asia/Kolkata'));
    expect(zones.some((z) => z.value === 'Asia/Calcutta')).toBe(false);
    expect(timeZoneOptions(new Date(), 'Antarctica/Troll').some((z) => z.value === 'Antarctica/Troll')).toBe(true);
  });
});

describe('Application URL (settings-application-url.md)', () => {
  it('TC-SETTINGS-APPLICATION-URL-02 gives each message in order', () => {
    expect(urlError('')).toBe('Enter the application URL.');
    expect(urlError('http://lepide.example.com')).toBe('The address must start with https://.');
    expect(urlError('https://lepide.example.com/app')).toBe('Enter the address only, without a path, for example https://lepide.example.com.');
    expect(urlError('https://user@lepide.example.com')).toBe('Enter the address only, without a path, for example https://lepide.example.com.');
    expect(urlError('https://lepide.example.com:99999')).toBe('Enter a valid address such as https://lepide.example.com or https://lepide.example.com:8443.');
    expect(urlError('https://exa mple')).toBe('Enter a valid address such as https://lepide.example.com or https://lepide.example.com:8443.');
    expect(urlError('https://lepide.example.com:8443')).toBeNull();
    expect(urlError('https://[2001:db8::1]')).toBeNull();
  });

  it('TC-SETTINGS-APPLICATION-URL-03 treats spaces, case and a trailing slash as no change', () => {
    expect(cleanUrl(' HTTPS://Lepide.Example.com/ ')).toBe(cleanUrl('https://lepide.example.com'));
  });
});

describe('Logs (settings-logs.md)', () => {
  it('writes the count line', () => {
    expect(countLine(1204, false)).toBe('1,204 entries');
    expect(countLine(148000, true)).toBe('About 148,000 entries');
    expect(countLine(1, false)).toBe('1 entry');
  });

  it('writes the integrity banner for each reason, in the tenant zone', () => {
    expect(integrityText({ checkedAt: '2026-11-03T02:00:00Z', result: 'broken', firstBadSeq: 10482, reason: 'entry_changed' }, 'Europe/London')).toBe(
      'The audit log failed its integrity check on 3 Nov 2026, 02:00. Entry 10,482 or a later entry may have been changed.',
    );
    expect(integrityText({ checkedAt: '2026-11-03T02:00:00Z', result: 'broken', firstBadSeq: 9, reason: 'truncated_or_rewritten' }, 'Europe/London')).toContain(
      'Entries recorded up to that check are missing or have been replaced.',
    );
    expect(integrityText({ checkedAt: null, result: 'never_run', firstBadSeq: null, reason: null }, 'Europe/London')).toBeNull();
  });
});
