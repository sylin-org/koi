/**
 * Zero-dependency Node.js (ESM) client for the Koi v1 local API and KOI/2 preface.
 */

export class KoiApiError extends Error {
  constructor(status, code, detail) {
    super(`Koi HTTP ${status} (${code}): ${detail}`);
    this.name = "KoiApiError";
    this.status = status;
    this.code = code;
    this.detail = detail;
  }
}

/**
 * Parses a single KOI/2 member-identity preface line from a local member socket/pipe.
 * @param {string} line
 */
export function parseKoi2Preface(line) {
  const parts = String(line).trim().split(/\s+/);
  if (parts.length === 3 && parts[0] === "KOI/2" && parts[1] === "LOCAL") {
    return { kind: "local", name: parts[2] };
  }
  if (
    parts.length === 5 &&
    parts[0] === "KOI/2" &&
    parts[1] === "MEMBER" &&
    parts[3].length === 64 &&
    parts[4].length === 64
  ) {
    return {
      kind: "member",
      name: parts[2],
      callerKeyId: parts[3],
      targetKeyId: parts[4],
    };
  }
  return null;
}

export class KoiClient {
  constructor(baseUrl = "http://127.0.0.1:5641", { token = null } = {}) {
    this.baseUrl = baseUrl.replace(/\/+$/, "");
    this.token = token;
  }

  async _request(method, path, body = undefined) {
    const headers = {};
    if (body !== undefined) headers["content-type"] = "application/json";
    if (this.token) headers["authorization"] = `Bearer ${this.token}`;
    const res = await fetch(`${this.baseUrl}${path}`, {
      method,
      headers,
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
    const text = await res.text();
    if (!res.ok) {
      let code = "http_error";
      let detail = text;
      try {
        const parsed = JSON.parse(text);
        if (parsed.code) code = String(parsed.code);
        if (parsed.error) detail = String(parsed.error);
      } catch {}
      throw new KoiApiError(res.status, code, detail);
    }
    return text;
  }

  async status() {
    return JSON.parse(await this._request("GET", "/v1/status"));
  }

  async metricsText() {
    return this._request("GET", "/metrics");
  }

  async query(source, output = "rows", query = {}) {
    return JSON.parse(
      await this._request("POST", "/v1/query", { source, output, query }),
    );
  }

  async replaceOffers(owner, offers) {
    return JSON.parse(
      await this._request("PUT", "/v1/offers", { owner, offers }),
    );
  }

  async explain(target) {
    return JSON.parse(
      await this._request("GET", `/v1/explain/${encodeURIComponent(target)}`),
    );
  }

  async cryptoPosture() {
    return JSON.parse(await this._request("GET", "/v1/crypto/posture"));
  }

  async cryptoCbom() {
    return JSON.parse(await this._request("GET", "/v1/crypto/cbom"));
  }

  async prometheusTargets() {
    return JSON.parse(await this._request("GET", "/v1/sd/prometheus"));
  }

  async jwks() {
    return JSON.parse(await this._request("GET", "/v1/identity/jwks"));
  }

  async sshCa() {
    return JSON.parse(await this._request("GET", "/v1/certmesh/ssh/ca"));
  }
}
