export class KoiApiError extends Error {
  readonly status: number;
  readonly code: string;
  readonly detail: string;
  constructor(status: number, code: string, detail: string);
}

export type Koi2Preface =
  | { kind: "accept"; name: string }
  | { kind: "connect"; name: string; targetKeyId: string }
  | { kind: "member"; name: string; callerKeyId: string; targetKeyId: string };

export function parseKoi2Preface(line: string): Koi2Preface | null;

export interface KoiClientOptions {
  token?: string | null;
}

export class KoiClient {
  readonly baseUrl: string;
  readonly token: string | null;

  constructor(baseUrl?: string, options?: KoiClientOptions);
  status(): Promise<Record<string, unknown>>;
  metricsText(): Promise<string>;
  query(
    source: string,
    output?: "rows" | "count" | "first" | "exists",
    query?: Record<string, unknown>,
  ): Promise<Record<string, unknown>>;
  replaceOffers(
    owner: string,
    offers: Array<Record<string, unknown>>,
  ): Promise<Record<string, unknown>>;
  explain(target: string): Promise<Record<string, unknown>>;
  cryptoPosture(): Promise<Record<string, unknown>>;
  cryptoCbom(): Promise<Record<string, unknown>>;
  prometheusTargets(): Promise<Array<Record<string, unknown>>>;
  jwks(): Promise<Record<string, unknown>>;
  sshCa(): Promise<Record<string, unknown>>;
}
