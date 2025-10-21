export interface NmapPort {
  portId: number;
  protocol: string;
  state: string;
  reason?: string;
  service?: {
    name?: string;
    product?: string;
    version?: string;
    extraInfo?: string;
    cpe?: string[];
  };
  scripts?: ScriptResult[];
}

export interface ScriptResult {
  id: string;
  output: string;
  table?: Record<string, string>;
}

export interface NmapHost {
  address: string;
  hostname?: string;
  status: string;
  statusReason?: string;
  os?: {
    name?: string;
    accuracy?: number;
    vendor?: string;
  };
  ports: NmapPort[];
  scripts?: ScriptResult[];
  notes?: string[];
}

export interface ParsedNmapRun {
  scanner: string;
  args: string;
  start: number;
  version?: string;
  hosts: NmapHost[];
  runtimeSummary?: {
    elapsed?: number;
    exitStatus?: string;
  };
}
