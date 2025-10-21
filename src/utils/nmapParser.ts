import { parseStringPromise } from 'xml2js';

import type { ParsedNmapRun, NmapHost, NmapPort, ScriptResult } from '../types/nmap.js';

interface RawNmapRun {
  $?: Record<string, string>;
  host?: RawHost | RawHost[];
  runstats?: {
    finished?: {
      $?: {
        elapsed?: string;
        exit?: string;
      };
    };
  };
}

interface RawHost {
  $?: Record<string, string>;
  address?: RawAddress | RawAddress[];
  hostnames?: {
    hostname?: RawHostname | RawHostname[];
  };
  status?: {
    $?: Record<string, string>;
  };
  os?: {
    osmatch?: RawOsMatch | RawOsMatch[];
  };
  ports?: {
    port?: RawPort | RawPort[];
  };
  hostscript?: {
    script?: RawScript | RawScript[];
  };
  notes?: {
    note?: RawNote | RawNote[];
  };
}

interface RawAddress {
  $?: {
    addr?: string;
    addrtype?: string;
  };
}

interface RawHostname {
  $?: {
    name?: string;
    type?: string;
  };
}

interface RawOsMatch {
  $?: {
    name?: string;
    accuracy?: string;
    line?: string;
  };
  osclass?: Array<{
    $?: {
      vendor?: string;
    };
  }>;
}

interface RawPort {
  $?: {
    portid?: string;
    protocol?: string;
  };
  state?: {
    $?: Record<string, string>;
  };
  service?: {
    $?: Record<string, string>;
    cpe?: RawCpe | RawCpe[];
  };
  script?: RawScript | RawScript[];
}

interface RawScript {
  $?: {
    id?: string;
    output?: string;
  };
  table?: RawTable | RawTable[];
}

interface RawTable {
  $?: {
    key?: string;
  };
  elem?: RawElem | RawElem[];
}

interface RawElem {
  $?: {
    key?: string;
  };
  _: string;
}

interface RawCpe {
  _: string;
}

interface RawNote {
  _?: string;
}

function ensureArray<T>(value: T | T[] | undefined): T[] {
  if (!value) {
    return [];
  }

  return Array.isArray(value) ? value : [value];
}

function normalizeScript(raw: RawScript): ScriptResult | undefined {
  const id = raw.$?.id;
  if (!id) {
    return undefined;
  }

  const output = raw.$?.output ?? '';
  const tableEntries = ensureArray(raw.table);
  if (tableEntries.length === 0) {
    return { id, output };
  }

  const table: Record<string, string> = {};
  for (const tableEntry of tableEntries) {
    const key = tableEntry.$?.key;
    if (!key) {
      continue;
    }

    const values = ensureArray(tableEntry.elem);
    const serialized = values
      .map((elem) => {
        if (elem.$?.key) {
          return `${elem.$.key}: ${elem._}`;
        }
        return elem._;
      })
      .join('; ');
    table[key] = serialized;
  }

  return { id, output, table };
}

function normalizePort(rawPort: RawPort): NmapPort | undefined {
  const portId = rawPort.$?.portid ? Number.parseInt(rawPort.$.portid, 10) : undefined;
  if (Number.isNaN(portId) || portId === undefined) {
    return undefined;
  }

  const protocol = rawPort.$?.protocol ?? 'tcp';
  const state = rawPort.state?.$?.state ?? rawPort.state?.$?.reason ?? 'unknown';
  const reason = rawPort.state?.$?.reason;
  const serviceAttrs = rawPort.service?.$ ?? {};

  const scripts = ensureArray(rawPort.script)
    .map((script) => normalizeScript(script))
    .filter((script): script is ScriptResult => Boolean(script));

  const cpeEntries = ensureArray(rawPort.service?.cpe)
    .map((entry) => entry._)
    .filter(Boolean) as string[];

  return {
    portId,
    protocol,
    state,
    reason,
    service: Object.keys(serviceAttrs).length
      ? {
          name: serviceAttrs.name,
          product: serviceAttrs.product,
          version: serviceAttrs.version,
          extraInfo: serviceAttrs.extrainfo,
          cpe: cpeEntries.length > 0 ? cpeEntries : undefined
        }
      : undefined,
    scripts: scripts.length > 0 ? scripts : undefined
  };
}

function normalizeHost(rawHost: RawHost): NmapHost | undefined {
  const addresses = ensureArray(rawHost.address);
  const primaryAddress =
    addresses.find((address) => address.$?.addrtype === 'ipv4') ??
    addresses.find((address) => address.$?.addrtype === 'ipv6') ??
    addresses[0];
  const address = primaryAddress?.$?.addr;
  if (!address) {
    return undefined;
  }

  const hostnames = ensureArray(rawHost.hostnames?.hostname)
    .map((hostname) => hostname.$?.name)
    .filter(Boolean);

  const status = rawHost.status?.$?.state ?? 'unknown';
  const statusReason = rawHost.status?.$?.reason;

  const osMatch = ensureArray(rawHost.os?.osmatch)[0];
  const ports = ensureArray(rawHost.ports?.port)
    .map((port) => normalizePort(port))
    .filter((port): port is NmapPort => Boolean(port));

  const scripts = ensureArray(rawHost.hostscript?.script)
    .map((script) => normalizeScript(script))
    .filter((script): script is ScriptResult => Boolean(script));

  const notes = ensureArray(rawHost.notes?.note)
    .map((note) => note._)
    .filter((value): value is string => Boolean(value));

  return {
    address,
    hostname: hostnames[0],
    status,
    statusReason,
    ports,
    scripts: scripts.length > 0 ? scripts : undefined,
    os: osMatch
      ? {
          name: osMatch.$?.name,
          accuracy: osMatch.$?.accuracy ? Number.parseInt(osMatch.$.accuracy, 10) : undefined,
          vendor: ensureArray(osMatch.osclass)
            .map((item) => item.$?.vendor)
            .find(Boolean)
        }
      : undefined,
    notes: notes.length > 0 ? notes : undefined
  };
}

export async function parseNmapXml(xml: string): Promise<ParsedNmapRun> {
  const parsed = await parseStringPromise(xml, {
    explicitArray: false,
    explicitRoot: false,
    mergeAttrs: false,
    trim: true
  });

  const rawRun: RawNmapRun | undefined = parsed?.nmaprun ?? parsed;
  if (!rawRun) {
    throw new Error('Unable to locate root <nmaprun> element in Nmap output');
  }

  const runAttributes = rawRun.$ ?? {};
  const hostEntries = ensureArray(rawRun.host);
  const hosts: NmapHost[] = hostEntries
    .map((host) => normalizeHost(host))
    .filter((host): host is NmapHost => Boolean(host));

  const runtimeSummary = {
    elapsed: rawRun.runstats?.finished?.$?.elapsed
      ? Number.parseFloat(rawRun.runstats.finished.$.elapsed)
      : undefined,
    exitStatus: rawRun.runstats?.finished?.$?.exit
  };

  return {
    scanner: runAttributes.scanner ?? 'nmap',
    args: runAttributes.args ?? '',
    start: runAttributes.start ? Number.parseInt(runAttributes.start, 10) : Date.now() / 1000,
    version: runAttributes.version,
    hosts,
    runtimeSummary
  };
}
