import { api } from '../../../shared/api/client';
import type { components } from '../../../shared/api/schema';

export type SettingItem = components['schemas']['SettingItem'];
export type InstallationSettingItem = components['schemas']['InstallationSettingItem'];

/** Settings by key, from GET /settings?prefix=… */
export async function loadSettings(prefix: string): Promise<Map<string, SettingItem>> {
  const { data } = await api.GET('/api/v1/settings', { params: { query: { prefix } as never } });
  if (!data) {
    throw new Error('Settings could not load.');
  }

  return new Map(data.items.map((i) => [i.key, i]));
}

export async function loadInstallationSettings(): Promise<Map<string, InstallationSettingItem>> {
  const { data } = await api.GET('/api/v1/installation/settings');
  if (!data) {
    throw new Error('Installation settings could not load.');
  }

  return new Map(data.items.map((i) => [i.key, i]));
}

/** Browsers list some zones under names IANA has since replaced; the console shows the current ones. */
const CURRENT_NAMES: Record<string, string> = {
  'Asia/Calcutta': 'Asia/Kolkata',
  'Asia/Katmandu': 'Asia/Kathmandu',
  'Asia/Saigon': 'Asia/Ho_Chi_Minh',
  'Asia/Rangoon': 'Asia/Yangon',
  'Europe/Kiev': 'Europe/Kyiv',
  'Atlantic/Faeroe': 'Atlantic/Faroe',
  'America/Buenos_Aires': 'America/Argentina/Buenos_Aires',
  'America/Godthab': 'America/Nuuk',
  'Pacific/Enderbury': 'Pacific/Kanton',
  'Pacific/Ponape': 'Pacific/Pohnpei',
  'Pacific/Truk': 'Pacific/Chuuk',
};

/** "(UTC+05:30) Asia/Kolkata", for every IANA zone, ordered by offset then name (settings-general.md §2.2). The saved zone is always listed. */
export function timeZoneOptions(at: Date = new Date(), saved?: string): { value: string; label: string }[] {
  const listed = typeof Intl.supportedValuesOf === 'function' ? Intl.supportedValuesOf('timeZone') : ['Etc/UTC'];
  const zones = [...new Set([...listed.map((z) => CURRENT_NAMES[z] ?? z), ...(saved ? [saved] : [])])];
  const offsetOf = (zone: string) => {
    const name = new Intl.DateTimeFormat('en-GB', { timeZone: zone, timeZoneName: 'longOffset' }).formatToParts(at).find((p) => p.type === 'timeZoneName')?.value ?? 'GMT';
    const match = /GMT([+-])(\d{2}):(\d{2})/.exec(name);
    const minutes = match ? (match[1] === '-' ? -1 : 1) * (Number(match[2]) * 60 + Number(match[3])) : 0;
    const sign = minutes < 0 ? '-' : '+';
    const abs = Math.abs(minutes);
    return { minutes, text: `UTC${sign}${String(Math.floor(abs / 60)).padStart(2, '0')}:${String(abs % 60).padStart(2, '0')}` };
  };

  const withUtc = zones.includes('Etc/UTC') ? zones : [...zones, 'Etc/UTC'];
  return withUtc
    .map((zone) => ({ zone, offset: offsetOf(zone) }))
    .sort((a, b) => a.offset.minutes - b.offset.minutes || a.zone.localeCompare(b.zone))
    .map(({ zone, offset }) => ({ value: zone, label: `(${offset.text}) ${zone}` }));
}

/** Lines of the allow-list text area: trimmed, blanks dropped, duplicates removed (settings-general.md §2.3). */
export function allowListLines(text: string): string[] {
  return [...new Set(text.split(/\r?\n/).map((l) => l.trim()).filter(Boolean))];
}

const ipv4 = /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/;

/** An IPv4 or IPv6 address, with an optional CIDR prefix. */
export function isAddressOrRange(text: string): boolean {
  const [address, prefix, ...rest] = text.split('/');
  if (rest.length > 0 || !address) {
    return false;
  }

  const v4 = ipv4.test(address);
  const v6 = !v4 && /^[0-9a-f:.]+$/i.test(address) && address.includes(':') && (address.match(/::/g)?.length ?? 0) <= 1;
  if (!v4 && !v6) {
    return false;
  }

  if (prefix === undefined) {
    return true;
  }

  const n = Number(prefix);
  return /^\d{1,3}$/.test(prefix) && n >= 0 && n <= (v4 ? 32 : 128);
}

/** The first invalid line, by number, or null (TC-SETTINGS-GENERAL-10). */
export function firstInvalidLine(text: string): number | null {
  const lines = text.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]!.trim();
    if (line && !isAddressOrRange(line)) {
      return i + 1;
    }
  }

  return null;
}
