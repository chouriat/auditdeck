/**
 * CVSS v4.0 vector parser, canonical builder, severity bands, and scoring engine (`FR-112`).
 *
 * Scoring tables (`CVSS4_LOOKUP_TABLE`, `MAX_COMPOSED`, `MAX_SEVERITY`) and MacroVector
 * interpolation algorithm ported from FIRST's official CVSS v4.0 reference calculator
 * (`https://github.com/FIRSTdotorg/cvss-v4-calculator`, commit `c5b0d409ae9f57c44264c6ce5f27d89298e1d32a`):
 *
 * Copyright (c) 2023 FIRST.ORG, Inc., Red Hat, and contributors
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions are met:
 *
 * 1. Redistributions of source code must retain the above copyright notice, this
 *    list of conditions and the following disclaimer.
 *
 * 2. Redistributions in binary form must reproduce the above copyright notice,
 *    this list of conditions and the following disclaimer in the documentation
 *    and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
 * AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
 * DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
 * SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
 * CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY,
 * OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
 * OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */

import { z } from 'zod';

export const Cvss4SeverityValues = ['NONE', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL'] as const;
export const Cvss4SeveritySchema = z.enum(Cvss4SeverityValues);
export type Cvss4Severity = z.infer<typeof Cvss4SeveritySchema>;
export const Cvss4Severity = Cvss4SeveritySchema.enum;

export type Cvss4Av = 'N' | 'A' | 'L' | 'P';
export type Cvss4Ac = 'L' | 'H';
export type Cvss4At = 'N' | 'P';
export type Cvss4Pr = 'N' | 'L' | 'H';
export type Cvss4Ui = 'N' | 'P' | 'A';
export type Cvss4Impact = 'H' | 'L' | 'N';
export type Cvss4ExploitMaturity = 'X' | 'A' | 'P' | 'U';
export type Cvss4SecurityRequirement = 'X' | 'H' | 'M' | 'L';
export type Cvss4ModifiedAv = 'X' | Cvss4Av;
export type Cvss4ModifiedAc = 'X' | Cvss4Ac;
export type Cvss4ModifiedAt = 'X' | Cvss4At;
export type Cvss4ModifiedPr = 'X' | Cvss4Pr;
export type Cvss4ModifiedUi = 'X' | Cvss4Ui;
export type Cvss4ModifiedImpact = 'X' | Cvss4Impact;
export type Cvss4ModifiedSafetyImpact = 'X' | 'S' | Cvss4Impact;
export type Cvss4Safety = 'X' | 'N' | 'P';
export type Cvss4Automatable = 'X' | 'N' | 'Y';
export type Cvss4Recovery = 'X' | 'A' | 'U' | 'I';
export type Cvss4ValueDensity = 'X' | 'D' | 'C';
export type Cvss4ResponseEffort = 'X' | 'L' | 'M' | 'H';
export type Cvss4ProviderUrgency = 'X' | 'Clear' | 'Green' | 'Amber' | 'Red';

export interface Cvss4BaseMetrics {
  readonly AV: Cvss4Av;
  readonly AC: Cvss4Ac;
  readonly AT: Cvss4At;
  readonly PR: Cvss4Pr;
  readonly UI: Cvss4Ui;
  readonly VC: Cvss4Impact;
  readonly VI: Cvss4Impact;
  readonly VA: Cvss4Impact;
  readonly SC: Cvss4Impact;
  readonly SI: Cvss4Impact;
  readonly SA: Cvss4Impact;
}

export interface Cvss4OptionalMetrics {
  // Threat (1)
  readonly E?: Cvss4ExploitMaturity | undefined;
  // Environmental — Security Requirements (3)
  readonly CR?: Cvss4SecurityRequirement | undefined;
  readonly IR?: Cvss4SecurityRequirement | undefined;
  readonly AR?: Cvss4SecurityRequirement | undefined;
  // Environmental — Modified Base (11)
  readonly MAV?: Cvss4ModifiedAv | undefined;
  readonly MAC?: Cvss4ModifiedAc | undefined;
  readonly MAT?: Cvss4ModifiedAt | undefined;
  readonly MPR?: Cvss4ModifiedPr | undefined;
  readonly MUI?: Cvss4ModifiedUi | undefined;
  readonly MVC?: Cvss4ModifiedImpact | undefined;
  readonly MVI?: Cvss4ModifiedImpact | undefined;
  readonly MVA?: Cvss4ModifiedImpact | undefined;
  readonly MSC?: Cvss4ModifiedImpact | undefined;
  readonly MSI?: Cvss4ModifiedSafetyImpact | undefined;
  readonly MSA?: Cvss4ModifiedSafetyImpact | undefined;
  // Supplemental (6)
  readonly S?: Cvss4Safety | undefined;
  readonly AU?: Cvss4Automatable | undefined;
  readonly R?: Cvss4Recovery | undefined;
  readonly V?: Cvss4ValueDensity | undefined;
  readonly RE?: Cvss4ResponseEffort | undefined;
  readonly U?: Cvss4ProviderUrgency | undefined;
}

export type Cvss4Metrics = Cvss4BaseMetrics & Cvss4OptionalMetrics;
export type Cvss4BaseMetricKey = keyof Cvss4BaseMetrics;
export type Cvss4MetricKey = keyof Cvss4Metrics;

export type ParseCvss4VectorResult =
  | { readonly ok: true; readonly metrics: Cvss4Metrics }
  | { readonly ok: false; readonly message: string };

export interface Cvss4MetricOptionDef<TValue extends string = string> {
  readonly value: TValue;
  readonly label: string;
}

export interface Cvss4BaseMetricDef<
  TKey extends Cvss4BaseMetricKey = Cvss4BaseMetricKey,
  TValue extends string = string,
> {
  readonly key: TKey;
  readonly group: 'exploitability' | 'vulnerable_impact' | 'subsequent_impact';
  readonly label: string;
  readonly options: readonly Cvss4MetricOptionDef<TValue>[];
}

export const CVSS4_BASE_METRIC_DEFS: readonly Cvss4BaseMetricDef[] = Object.freeze([
  Object.freeze({
    key: 'AV',
    group: 'exploitability',
    label: 'Attack vector',
    options: Object.freeze([
      Object.freeze({ value: 'N', label: 'Network' }),
      Object.freeze({ value: 'A', label: 'Adjacent' }),
      Object.freeze({ value: 'L', label: 'Local' }),
      Object.freeze({ value: 'P', label: 'Physical' }),
    ]),
  }),
  Object.freeze({
    key: 'AC',
    group: 'exploitability',
    label: 'Attack complexity',
    options: Object.freeze([
      Object.freeze({ value: 'L', label: 'Low' }),
      Object.freeze({ value: 'H', label: 'High' }),
    ]),
  }),
  Object.freeze({
    key: 'AT',
    group: 'exploitability',
    label: 'Attack requirements',
    options: Object.freeze([
      Object.freeze({ value: 'N', label: 'None' }),
      Object.freeze({ value: 'P', label: 'Present' }),
    ]),
  }),
  Object.freeze({
    key: 'PR',
    group: 'exploitability',
    label: 'Privileges required',
    options: Object.freeze([
      Object.freeze({ value: 'N', label: 'None' }),
      Object.freeze({ value: 'L', label: 'Low' }),
      Object.freeze({ value: 'H', label: 'High' }),
    ]),
  }),
  Object.freeze({
    key: 'UI',
    group: 'exploitability',
    label: 'User interaction',
    options: Object.freeze([
      Object.freeze({ value: 'N', label: 'None' }),
      Object.freeze({ value: 'P', label: 'Passive' }),
      Object.freeze({ value: 'A', label: 'Active' }),
    ]),
  }),
  Object.freeze({
    key: 'VC',
    group: 'vulnerable_impact',
    label: 'Vulnerable system confidentiality',
    options: Object.freeze([
      Object.freeze({ value: 'N', label: 'None' }),
      Object.freeze({ value: 'L', label: 'Low' }),
      Object.freeze({ value: 'H', label: 'High' }),
    ]),
  }),
  Object.freeze({
    key: 'VI',
    group: 'vulnerable_impact',
    label: 'Vulnerable system integrity',
    options: Object.freeze([
      Object.freeze({ value: 'N', label: 'None' }),
      Object.freeze({ value: 'L', label: 'Low' }),
      Object.freeze({ value: 'H', label: 'High' }),
    ]),
  }),
  Object.freeze({
    key: 'VA',
    group: 'vulnerable_impact',
    label: 'Vulnerable system availability',
    options: Object.freeze([
      Object.freeze({ value: 'N', label: 'None' }),
      Object.freeze({ value: 'L', label: 'Low' }),
      Object.freeze({ value: 'H', label: 'High' }),
    ]),
  }),
  Object.freeze({
    key: 'SC',
    group: 'subsequent_impact',
    label: 'Subsequent system confidentiality',
    options: Object.freeze([
      Object.freeze({ value: 'N', label: 'None' }),
      Object.freeze({ value: 'L', label: 'Low' }),
      Object.freeze({ value: 'H', label: 'High' }),
    ]),
  }),
  Object.freeze({
    key: 'SI',
    group: 'subsequent_impact',
    label: 'Subsequent system integrity',
    options: Object.freeze([
      Object.freeze({ value: 'N', label: 'None' }),
      Object.freeze({ value: 'L', label: 'Low' }),
      Object.freeze({ value: 'H', label: 'High' }),
    ]),
  }),
  Object.freeze({
    key: 'SA',
    group: 'subsequent_impact',
    label: 'Subsequent system availability',
    options: Object.freeze([
      Object.freeze({ value: 'N', label: 'None' }),
      Object.freeze({ value: 'L', label: 'Low' }),
      Object.freeze({ value: 'H', label: 'High' }),
    ]),
  }),
]);

export const CVSS4_BASE_METRIC_KEYS: readonly Cvss4BaseMetricKey[] = Object.freeze([
  'AV',
  'AC',
  'AT',
  'PR',
  'UI',
  'VC',
  'VI',
  'VA',
  'SC',
  'SI',
  'SA',
]);

const EXPECTED_METRIC_VALUES: Readonly<Record<Cvss4MetricKey, readonly string[]>> = Object.freeze({
  // Base (11 metrics)
  AV: Object.freeze(['N', 'A', 'L', 'P']),
  AC: Object.freeze(['L', 'H']),
  AT: Object.freeze(['N', 'P']),
  PR: Object.freeze(['N', 'L', 'H']),
  UI: Object.freeze(['N', 'P', 'A']),
  VC: Object.freeze(['H', 'L', 'N']),
  VI: Object.freeze(['H', 'L', 'N']),
  VA: Object.freeze(['H', 'L', 'N']),
  SC: Object.freeze(['H', 'L', 'N']),
  SI: Object.freeze(['H', 'L', 'N']),
  SA: Object.freeze(['H', 'L', 'N']),
  // Threat (1 metric)
  E: Object.freeze(['X', 'A', 'P', 'U']),
  // Environmental (14 metrics)
  CR: Object.freeze(['X', 'H', 'M', 'L']),
  IR: Object.freeze(['X', 'H', 'M', 'L']),
  AR: Object.freeze(['X', 'H', 'M', 'L']),
  MAV: Object.freeze(['X', 'N', 'A', 'L', 'P']),
  MAC: Object.freeze(['X', 'L', 'H']),
  MAT: Object.freeze(['X', 'N', 'P']),
  MPR: Object.freeze(['X', 'N', 'L', 'H']),
  MUI: Object.freeze(['X', 'N', 'P', 'A']),
  MVC: Object.freeze(['X', 'H', 'L', 'N']),
  MVI: Object.freeze(['X', 'H', 'L', 'N']),
  MVA: Object.freeze(['X', 'H', 'L', 'N']),
  MSC: Object.freeze(['X', 'H', 'L', 'N']),
  MSI: Object.freeze(['X', 'S', 'H', 'L', 'N']),
  MSA: Object.freeze(['X', 'S', 'H', 'L', 'N']),
  // Supplemental (6 metrics)
  S: Object.freeze(['X', 'N', 'P']),
  AU: Object.freeze(['X', 'N', 'Y']),
  R: Object.freeze(['X', 'A', 'U', 'I']),
  V: Object.freeze(['X', 'D', 'C']),
  RE: Object.freeze(['X', 'L', 'M', 'H']),
  U: Object.freeze(['X', 'Clear', 'Green', 'Amber', 'Red']),
});

export const CVSS4_METRIC_ORDER: readonly Cvss4MetricKey[] = Object.freeze(
  Object.keys(EXPECTED_METRIC_VALUES) as Cvss4MetricKey[],
);

const METRIC_INDEX_BY_KEY: ReadonlyMap<string, number> = new Map(
  CVSS4_METRIC_ORDER.map((key, idx) => [key, idx]),
);

const BASE_METRIC_KEY_SET: ReadonlySet<string> = new Set(CVSS4_BASE_METRIC_KEYS);

const CVSS4_PREFIX = 'CVSS:4.0/';

/**
 * Parses and strictly validates a CVSS v4.0 vector string (`FR-112`):
 * - `CVSS:4.0/` prefix,
 * - All 11 mandatory base metrics present,
 * - Known metric names and values only,
 * - No duplicate metrics,
 * - Official FIRST CVSS v4.0 metric order (Base -> Threat -> Environmental -> Supplemental).
 */
export function parseCvss4Vector(vector: string): ParseCvss4VectorResult {
  if (typeof vector !== 'string' || vector.length === 0) {
    return Object.freeze({
      ok: false,
      message: 'CVSS 4.0 vector must not be empty.',
    });
  }

  if (!vector.startsWith(CVSS4_PREFIX)) {
    return Object.freeze({
      ok: false,
      message: 'CVSS 4.0 vector must start with "CVSS:4.0/".',
    });
  }

  const body = vector.slice(CVSS4_PREFIX.length);
  if (body.length === 0) {
    return Object.freeze({
      ok: false,
      message: 'CVSS 4.0 vector must include all 11 base metrics.',
    });
  }

  const segments = body.split('/');
  const rawMetrics: Record<string, string> = {};
  const seenKeys = new Set<string>();
  let lastOrderIndex = -1;
  let lastMetricKey = '';

  for (const segment of segments) {
    if (segment.length === 0) {
      return Object.freeze({
        ok: false,
        message: 'CVSS 4.0 vector contains an empty metric segment.',
      });
    }

    const colonIdx = segment.indexOf(':');
    if (colonIdx <= 0 || segment.indexOf(':', colonIdx + 1) !== -1) {
      return Object.freeze({
        ok: false,
        message: `Malformed CVSS 4.0 metric segment "${segment}".`,
      });
    }

    const key = segment.slice(0, colonIdx);
    const val = segment.slice(colonIdx + 1);

    const orderIdx = METRIC_INDEX_BY_KEY.get(key);
    if (orderIdx === undefined || !Object.hasOwn(EXPECTED_METRIC_VALUES, key)) {
      return Object.freeze({
        ok: false,
        message: `Unknown CVSS 4.0 metric "${key}".`,
      });
    }

    if (seenKeys.has(key)) {
      return Object.freeze({
        ok: false,
        message: `Duplicate CVSS 4.0 metric "${key}".`,
      });
    }

    if (orderIdx < lastOrderIndex) {
      return Object.freeze({
        ok: false,
        message: `CVSS 4.0 metric "${key}" is out of order (appeared after "${lastMetricKey}").`,
      });
    }

    const allowedValues = EXPECTED_METRIC_VALUES[key as Cvss4MetricKey];
    if (!allowedValues.includes(val)) {
      return Object.freeze({
        ok: false,
        message: `Invalid value "${val}" for CVSS 4.0 metric "${key}".`,
      });
    }

    seenKeys.add(key);
    lastOrderIndex = orderIdx;
    lastMetricKey = key;
    rawMetrics[key] = val;
  }

  const missingBase = CVSS4_BASE_METRIC_KEYS.filter((baseKey) => !seenKeys.has(baseKey));
  if (missingBase.length > 0) {
    return Object.freeze({
      ok: false,
      message: `Missing required CVSS 4.0 base ${missingBase.length === 1 ? 'metric' : 'metrics'}: ${missingBase.join(', ')}.`,
    });
  }

  return Object.freeze({
    ok: true,
    metrics: Object.freeze(rawMetrics) as unknown as Cvss4Metrics,
  });
}

/**
 * Serializes `Cvss4Metrics` into canonical CVSS v4.0 vector order (`CVSS:4.0/...`),
 * omitting any optional metric that is `undefined` or `'X'` (not defined).
 */
export function buildCvss4Vector(metrics: Cvss4Metrics): string {
  if (typeof metrics !== 'object' || metrics === null) {
    throw new TypeError('CVSS 4.0 metrics object is required.');
  }

  const record = metrics as unknown as Readonly<Record<string, unknown>>;
  const parts: string[] = [];

  for (const key of CVSS4_METRIC_ORDER) {
    const rawVal = Object.hasOwn(record, key) ? record[key] : undefined;
    const isBase = BASE_METRIC_KEY_SET.has(key);

    if (rawVal === undefined || (!isBase && rawVal === 'X')) {
      if (isBase) {
        throw new Error(`Missing required CVSS 4.0 base metric "${key}".`);
      }
      continue;
    }

    if (typeof rawVal !== 'string' || !EXPECTED_METRIC_VALUES[key].includes(rawVal)) {
      throw new Error(`Invalid value "${String(rawVal)}" for CVSS 4.0 metric "${key}".`);
    }

    parts.push(`${key}:${rawVal}`);
  }

  return `${CVSS4_PREFIX}${parts.join('/')}`;
}

/**
 * Maps a CVSS v4.0 score (`0.0` to `10.0`) to its FIRST qualitative severity rating:
 * - `0.0`: `NONE`
 * - `0.1` to `3.9`: `LOW`
 * - `4.0` to `6.9`: `MEDIUM`
 * - `7.0` to `8.9`: `HIGH`
 * - `9.0` to `10.0`: `CRITICAL`
 */
export function cvss4Severity(score: number): Cvss4Severity {
  if (typeof score !== 'number' || !Number.isFinite(score) || score < 0 || score > 10) {
    throw new RangeError(
      `CVSS 4.0 score must be between 0.0 and 10.0 (received ${String(score)}).`,
    );
  }
  const rounded = Math.round(score * 10) / 10;
  if (rounded === 0) {
    return Cvss4Severity.NONE;
  }
  if (rounded < 4.0) {
    return Cvss4Severity.LOW;
  }
  if (rounded < 7.0) {
    return Cvss4Severity.MEDIUM;
  }
  if (rounded < 9.0) {
    return Cvss4Severity.HIGH;
  }
  return Cvss4Severity.CRITICAL;
}

// ---- FIRST CVSS v4.0 Reference Scoring Tables & Algorithm (BSD-2-Clause) ----

const CVSS4_LOOKUP_TABLE: Readonly<Record<string, number>> = Object.freeze({
  '000000': 10,
  '000001': 9.9,
  '000010': 9.8,
  '000011': 9.5,
  '000020': 9.5,
  '000021': 9.2,
  '000100': 10,
  '000101': 9.6,
  '000110': 9.3,
  '000111': 8.7,
  '000120': 9.1,
  '000121': 8.1,
  '000200': 9.3,
  '000201': 9,
  '000210': 8.9,
  '000211': 8,
  '000220': 8.1,
  '000221': 6.8,
  '001000': 9.8,
  '001001': 9.5,
  '001010': 9.5,
  '001011': 9.2,
  '001020': 9,
  '001021': 8.4,
  '001100': 9.3,
  '001101': 9.2,
  '001110': 8.9,
  '001111': 8.1,
  '001120': 8.1,
  '001121': 6.5,
  '001200': 8.8,
  '001201': 8,
  '001210': 7.8,
  '001211': 7,
  '001220': 6.9,
  '001221': 4.8,
  '002001': 9.2,
  '002011': 8.2,
  '002021': 7.2,
  '002101': 7.9,
  '002111': 6.9,
  '002121': 5,
  '002201': 6.9,
  '002211': 5.5,
  '002221': 2.7,
  '010000': 9.9,
  '010001': 9.7,
  '010010': 9.5,
  '010011': 9.2,
  '010020': 9.2,
  '010021': 8.5,
  '010100': 9.5,
  '010101': 9.1,
  '010110': 9,
  '010111': 8.3,
  '010120': 8.4,
  '010121': 7.1,
  '010200': 9.2,
  '010201': 8.1,
  '010210': 8.2,
  '010211': 7.1,
  '010220': 7.2,
  '010221': 5.3,
  '011000': 9.5,
  '011001': 9.3,
  '011010': 9.2,
  '011011': 8.5,
  '011020': 8.5,
  '011021': 7.3,
  '011100': 9.2,
  '011101': 8.2,
  '011110': 8,
  '011111': 7.2,
  '011120': 7,
  '011121': 5.9,
  '011200': 8.4,
  '011201': 7,
  '011210': 7.1,
  '011211': 5.2,
  '011220': 5,
  '011221': 3,
  '012001': 8.6,
  '012011': 7.5,
  '012021': 5.2,
  '012101': 7.1,
  '012111': 5.2,
  '012121': 2.9,
  '012201': 6.3,
  '012211': 2.9,
  '012221': 1.7,
  '100000': 9.8,
  '100001': 9.5,
  '100010': 9.4,
  '100011': 8.7,
  '100020': 9.1,
  '100021': 8.1,
  '100100': 9.4,
  '100101': 8.9,
  '100110': 8.6,
  '100111': 7.4,
  '100120': 7.7,
  '100121': 6.4,
  '100200': 8.7,
  '100201': 7.5,
  '100210': 7.4,
  '100211': 6.3,
  '100220': 6.3,
  '100221': 4.9,
  '101000': 9.4,
  '101001': 8.9,
  '101010': 8.8,
  '101011': 7.7,
  '101020': 7.6,
  '101021': 6.7,
  '101100': 8.6,
  '101101': 7.6,
  '101110': 7.4,
  '101111': 5.8,
  '101120': 5.9,
  '101121': 5,
  '101200': 7.2,
  '101201': 5.7,
  '101210': 5.7,
  '101211': 5.2,
  '101220': 5.2,
  '101221': 2.5,
  '102001': 8.3,
  '102011': 7,
  '102021': 5.4,
  '102101': 6.5,
  '102111': 5.8,
  '102121': 2.6,
  '102201': 5.3,
  '102211': 2.1,
  '102221': 1.3,
  '110000': 9.5,
  '110001': 9,
  '110010': 8.8,
  '110011': 7.6,
  '110020': 7.6,
  '110021': 7,
  '110100': 9,
  '110101': 7.7,
  '110110': 7.5,
  '110111': 6.2,
  '110120': 6.1,
  '110121': 5.3,
  '110200': 7.7,
  '110201': 6.6,
  '110210': 6.8,
  '110211': 5.9,
  '110220': 5.2,
  '110221': 3,
  '111000': 8.9,
  '111001': 7.8,
  '111010': 7.6,
  '111011': 6.7,
  '111020': 6.2,
  '111021': 5.8,
  '111100': 7.4,
  '111101': 5.9,
  '111110': 5.7,
  '111111': 5.7,
  '111120': 4.7,
  '111121': 2.3,
  '111200': 6.1,
  '111201': 5.2,
  '111210': 5.7,
  '111211': 2.9,
  '111220': 2.4,
  '111221': 1.6,
  '112001': 7.1,
  '112011': 5.9,
  '112021': 3,
  '112101': 5.8,
  '112111': 2.6,
  '112121': 1.5,
  '112201': 2.3,
  '112211': 1.3,
  '112221': 0.6,
  '200000': 9.3,
  '200001': 8.7,
  '200010': 8.6,
  '200011': 7.2,
  '200020': 7.5,
  '200021': 5.8,
  '200100': 8.6,
  '200101': 7.4,
  '200110': 7.4,
  '200111': 6.1,
  '200120': 5.6,
  '200121': 3.4,
  '200200': 7,
  '200201': 5.4,
  '200210': 5.2,
  '200211': 4,
  '200220': 4,
  '200221': 2.2,
  '201000': 8.5,
  '201001': 7.5,
  '201010': 7.4,
  '201011': 5.5,
  '201020': 6.2,
  '201021': 5.1,
  '201100': 7.2,
  '201101': 5.7,
  '201110': 5.5,
  '201111': 4.1,
  '201120': 4.6,
  '201121': 1.9,
  '201200': 5.3,
  '201201': 3.6,
  '201210': 3.4,
  '201211': 1.9,
  '201220': 1.9,
  '201221': 0.8,
  '202001': 6.4,
  '202011': 5.1,
  '202021': 2,
  '202101': 4.7,
  '202111': 2.1,
  '202121': 1.1,
  '202201': 2.4,
  '202211': 0.9,
  '202221': 0.4,
  '210000': 8.8,
  '210001': 7.5,
  '210010': 7.3,
  '210011': 5.3,
  '210020': 6,
  '210021': 5,
  '210100': 7.3,
  '210101': 5.5,
  '210110': 5.9,
  '210111': 4,
  '210120': 4.1,
  '210121': 2,
  '210200': 5.4,
  '210201': 4.3,
  '210210': 4.5,
  '210211': 2.2,
  '210220': 2,
  '210221': 1.1,
  '211000': 7.5,
  '211001': 5.5,
  '211010': 5.8,
  '211011': 4.5,
  '211020': 4,
  '211021': 2.1,
  '211100': 6.1,
  '211101': 5.1,
  '211110': 4.8,
  '211111': 1.8,
  '211120': 2,
  '211121': 0.9,
  '211200': 4.6,
  '211201': 1.8,
  '211210': 1.7,
  '211211': 0.7,
  '211220': 0.8,
  '211221': 0.2,
  '212001': 5.3,
  '212011': 2.4,
  '212021': 1.4,
  '212101': 2.4,
  '212111': 1.2,
  '212121': 0.5,
  '212201': 1,
  '212211': 0.3,
  '212221': 0.1,
});

const MAX_COMPOSED = Object.freeze({
  eq1: Object.freeze({
    0: Object.freeze(['AV:N/PR:N/UI:N/']),
    1: Object.freeze(['AV:A/PR:N/UI:N/', 'AV:N/PR:L/UI:N/', 'AV:N/PR:N/UI:P/']),
    2: Object.freeze(['AV:P/PR:N/UI:N/', 'AV:A/PR:L/UI:P/']),
  }) as Readonly<Record<string, readonly string[]>>,
  eq2: Object.freeze({
    0: Object.freeze(['AC:L/AT:N/']),
    1: Object.freeze(['AC:H/AT:N/', 'AC:L/AT:P/']),
  }) as Readonly<Record<string, readonly string[]>>,
  eq3: Object.freeze({
    0: Object.freeze({
      0: Object.freeze(['VC:H/VI:H/VA:H/CR:H/IR:H/AR:H/']),
      1: Object.freeze(['VC:H/VI:H/VA:L/CR:M/IR:M/AR:H/', 'VC:H/VI:H/VA:H/CR:M/IR:M/AR:M/']),
    }),
    1: Object.freeze({
      0: Object.freeze(['VC:L/VI:H/VA:H/CR:H/IR:H/AR:H/', 'VC:H/VI:L/VA:H/CR:H/IR:H/AR:H/']),
      1: Object.freeze([
        'VC:L/VI:H/VA:L/CR:H/IR:M/AR:H/',
        'VC:L/VI:H/VA:H/CR:H/IR:M/AR:M/',
        'VC:H/VI:L/VA:H/CR:M/IR:H/AR:M/',
        'VC:H/VI:L/VA:L/CR:M/IR:H/AR:H/',
        'VC:L/VI:L/VA:H/CR:H/IR:H/AR:M/',
      ]),
    }),
    2: Object.freeze({
      1: Object.freeze(['VC:L/VI:L/VA:L/CR:H/IR:H/AR:H/']),
    }),
  }) as Readonly<Record<string, Readonly<Record<string, readonly string[]>>>>,
  eq4: Object.freeze({
    0: Object.freeze(['SC:H/SI:S/SA:S/']),
    1: Object.freeze(['SC:H/SI:H/SA:H/']),
    2: Object.freeze(['SC:L/SI:L/SA:L/']),
  }) as Readonly<Record<string, readonly string[]>>,
  eq5: Object.freeze({
    0: Object.freeze(['E:A/']),
    1: Object.freeze(['E:P/']),
    2: Object.freeze(['E:U/']),
  }) as Readonly<Record<string, readonly string[]>>,
});

const MAX_SEVERITY = Object.freeze({
  eq1: Object.freeze({ 0: 1, 1: 4, 2: 5 }) as Readonly<Record<number, number>>,
  eq2: Object.freeze({ 0: 1, 1: 2 }) as Readonly<Record<number, number>>,
  eq3eq6: Object.freeze({
    0: Object.freeze({ 0: 7, 1: 6 }) as Readonly<Record<number, number>>,
    1: Object.freeze({ 0: 8, 1: 8 }) as Readonly<Record<number, number>>,
    2: Object.freeze({ 1: 10 }) as Readonly<Record<number, number>>,
  }) as Readonly<Record<number, Readonly<Record<number, number>>>>,
  eq4: Object.freeze({ 0: 6, 1: 5, 2: 4 }) as Readonly<Record<number, number>>,
});

const AV_LEVELS: Readonly<Record<string, number>> = Object.freeze({
  N: 0.0,
  A: 0.1,
  L: 0.2,
  P: 0.3,
});
const PR_LEVELS: Readonly<Record<string, number>> = Object.freeze({ N: 0.0, L: 0.1, H: 0.2 });
const UI_LEVELS: Readonly<Record<string, number>> = Object.freeze({ N: 0.0, P: 0.1, A: 0.2 });
const AC_LEVELS: Readonly<Record<string, number>> = Object.freeze({ L: 0.0, H: 0.1 });
const AT_LEVELS: Readonly<Record<string, number>> = Object.freeze({ N: 0.0, P: 0.1 });
const VC_LEVELS: Readonly<Record<string, number>> = Object.freeze({ H: 0.0, L: 0.1, N: 0.2 });
const VI_LEVELS: Readonly<Record<string, number>> = Object.freeze({ H: 0.0, L: 0.1, N: 0.2 });
const VA_LEVELS: Readonly<Record<string, number>> = Object.freeze({ H: 0.0, L: 0.1, N: 0.2 });
const SC_LEVELS: Readonly<Record<string, number>> = Object.freeze({ H: 0.1, L: 0.2, N: 0.3 });
const SI_LEVELS: Readonly<Record<string, number>> = Object.freeze({
  S: 0.0,
  H: 0.1,
  L: 0.2,
  N: 0.3,
});
const SA_LEVELS: Readonly<Record<string, number>> = Object.freeze({
  S: 0.0,
  H: 0.1,
  L: 0.2,
  N: 0.3,
});
const CR_LEVELS: Readonly<Record<string, number>> = Object.freeze({ H: 0.0, M: 0.1, L: 0.2 });
const IR_LEVELS: Readonly<Record<string, number>> = Object.freeze({ H: 0.0, M: 0.1, L: 0.2 });
const AR_LEVELS: Readonly<Record<string, number>> = Object.freeze({ H: 0.0, M: 0.1, L: 0.2 });

function effectiveMetric(
  selected: Readonly<Record<string, string | undefined>>,
  metric: string,
): string {
  const raw = Object.hasOwn(selected, metric) ? (selected[metric] ?? 'X') : 'X';

  if (metric === 'E' && raw === 'X') {
    return 'A';
  }
  if ((metric === 'CR' || metric === 'IR' || metric === 'AR') && raw === 'X') {
    return 'H';
  }

  const modifiedKey = `M${metric}`;
  if (Object.hasOwn(selected, modifiedKey)) {
    const modifiedVal = selected[modifiedKey];
    if (modifiedVal !== undefined && modifiedVal !== 'X') {
      return modifiedVal;
    }
  }

  return raw;
}

function computeMacroVector(selected: Readonly<Record<string, string | undefined>>): string {
  const av = effectiveMetric(selected, 'AV');
  const pr = effectiveMetric(selected, 'PR');
  const ui = effectiveMetric(selected, 'UI');
  const ac = effectiveMetric(selected, 'AC');
  const at = effectiveMetric(selected, 'AT');
  const vc = effectiveMetric(selected, 'VC');
  const vi = effectiveMetric(selected, 'VI');
  const va = effectiveMetric(selected, 'VA');
  const sc = effectiveMetric(selected, 'SC');
  const si = effectiveMetric(selected, 'SI');
  const sa = effectiveMetric(selected, 'SA');
  const msi = effectiveMetric(selected, 'MSI');
  const msa = effectiveMetric(selected, 'MSA');
  const e = effectiveMetric(selected, 'E');
  const cr = effectiveMetric(selected, 'CR');
  const ir = effectiveMetric(selected, 'IR');
  const ar = effectiveMetric(selected, 'AR');

  let eq1: string;
  if (av === 'N' && pr === 'N' && ui === 'N') {
    eq1 = '0';
  } else if (
    (av === 'N' || pr === 'N' || ui === 'N') &&
    !(av === 'N' && pr === 'N' && ui === 'N') &&
    av !== 'P'
  ) {
    eq1 = '1';
  } else {
    eq1 = '2';
  }

  const eq2 = ac === 'L' && at === 'N' ? '0' : '1';

  let eq3: string;
  if (vc === 'H' && vi === 'H') {
    eq3 = '0';
  } else if (!(vc === 'H' && vi === 'H') && (vc === 'H' || vi === 'H' || va === 'H')) {
    eq3 = '1';
  } else {
    eq3 = '2';
  }

  let eq4: string;
  if (msi === 'S' || msa === 'S') {
    eq4 = '0';
  } else if (sc === 'H' || si === 'H' || sa === 'H') {
    eq4 = '1';
  } else {
    eq4 = '2';
  }

  let eq5: string;
  if (e === 'A') {
    eq5 = '0';
  } else if (e === 'P') {
    eq5 = '1';
  } else {
    eq5 = '2';
  }

  const eq6 =
    (cr === 'H' && vc === 'H') || (ir === 'H' && vi === 'H') || (ar === 'H' && va === 'H')
      ? '0'
      : '1';

  return `${eq1}${eq2}${eq3}${eq4}${eq5}${eq6}`;
}

function extractValueFromMaxVector(metric: string, maxVector: string): string {
  const tokenPrefix = `${metric}:`;
  for (const part of maxVector.split('/')) {
    if (part.startsWith(tokenPrefix)) {
      return part.slice(tokenPrefix.length);
    }
  }
  return '';
}

function lookupMacroScore(macro: string): number {
  return Object.hasOwn(CVSS4_LOOKUP_TABLE, macro) ? CVSS4_LOOKUP_TABLE[macro]! : Number.NaN;
}

/**
 * Computes the official CVSS v4.0 numerical score (`0.0` to `10.0`, rounded to one decimal place).
 * Throws an `Error` if `vector` is not a valid CVSS v4.0 vector.
 */
export function scoreCvss4(vector: string): number {
  const parsed = parseCvss4Vector(vector);
  if (!parsed.ok) {
    throw new Error(parsed.message);
  }

  const selected = parsed.metrics as unknown as Readonly<Record<string, string | undefined>>;

  if (['VC', 'VI', 'VA', 'SC', 'SI', 'SA'].every((m) => effectiveMetric(selected, m) === 'N')) {
    return 0.0;
  }

  const mv = computeMacroVector(selected);
  let value = lookupMacroScore(mv);

  const eq1 = Number.parseInt(mv[0]!, 10);
  const eq2 = Number.parseInt(mv[1]!, 10);
  const eq3 = Number.parseInt(mv[2]!, 10);
  const eq4 = Number.parseInt(mv[3]!, 10);
  const eq5 = Number.parseInt(mv[4]!, 10);
  const eq6 = Number.parseInt(mv[5]!, 10);

  const eq1NextLower = `${eq1 + 1}${eq2}${eq3}${eq4}${eq5}${eq6}`;
  const eq2NextLower = `${eq1}${eq2 + 1}${eq3}${eq4}${eq5}${eq6}`;
  const eq4NextLower = `${eq1}${eq2}${eq3}${eq4 + 1}${eq5}${eq6}`;
  const eq5NextLower = `${eq1}${eq2}${eq3}${eq4}${eq5 + 1}${eq6}`;

  const scoreEq1Next = lookupMacroScore(eq1NextLower);
  const scoreEq2Next = lookupMacroScore(eq2NextLower);
  let scoreEq3Eq6Next: number;

  if (eq3 === 0 && eq6 === 0) {
    const leftScore = lookupMacroScore(`${eq1}${eq2}${eq3}${eq4}${eq5}${eq6 + 1}`);
    const rightScore = lookupMacroScore(`${eq1}${eq2}${eq3 + 1}${eq4}${eq5}${eq6}`);
    scoreEq3Eq6Next = leftScore > rightScore ? leftScore : rightScore;
  } else if (eq3 === 1 && eq6 === 1) {
    scoreEq3Eq6Next = lookupMacroScore(`${eq1}${eq2}${eq3 + 1}${eq4}${eq5}${eq6}`);
  } else if (eq3 === 0 && eq6 === 1) {
    scoreEq3Eq6Next = lookupMacroScore(`${eq1}${eq2}${eq3 + 1}${eq4}${eq5}${eq6}`);
  } else if (eq3 === 1 && eq6 === 0) {
    scoreEq3Eq6Next = lookupMacroScore(`${eq1}${eq2}${eq3}${eq4}${eq5}${eq6 + 1}`);
  } else {
    scoreEq3Eq6Next = lookupMacroScore(`${eq1}${eq2}${eq3 + 1}${eq4}${eq5}${eq6 + 1}`);
  }

  const scoreEq4Next = lookupMacroScore(eq4NextLower);
  const scoreEq5Next = lookupMacroScore(eq5NextLower);

  const eq1Maxes = MAX_COMPOSED.eq1[mv[0]!] ?? [];
  const eq2Maxes = MAX_COMPOSED.eq2[mv[1]!] ?? [];
  const eq3Eq6Maxes = MAX_COMPOSED.eq3[mv[2]!]?.[mv[5]!] ?? [];
  const eq4Maxes = MAX_COMPOSED.eq4[mv[3]!] ?? [];
  const eq5Maxes = MAX_COMPOSED.eq5[mv[4]!] ?? [];

  const maxVectors: string[] = [];
  for (const m1 of eq1Maxes) {
    for (const m2 of eq2Maxes) {
      for (const m36 of eq3Eq6Maxes) {
        for (const m4 of eq4Maxes) {
          for (const m5 of eq5Maxes) {
            maxVectors.push(m1 + m2 + m36 + m4 + m5);
          }
        }
      }
    }
  }

  let distAv = 0;
  let distPr = 0;
  let distUi = 0;
  let distAc = 0;
  let distAt = 0;
  let distVc = 0;
  let distVi = 0;
  let distVa = 0;
  let distSc = 0;
  let distSi = 0;
  let distSa = 0;
  let distCr = 0;
  let distIr = 0;
  let distAr = 0;

  for (const maxVec of maxVectors) {
    distAv =
      AV_LEVELS[effectiveMetric(selected, 'AV')]! -
      AV_LEVELS[extractValueFromMaxVector('AV', maxVec)]!;
    distPr =
      PR_LEVELS[effectiveMetric(selected, 'PR')]! -
      PR_LEVELS[extractValueFromMaxVector('PR', maxVec)]!;
    distUi =
      UI_LEVELS[effectiveMetric(selected, 'UI')]! -
      UI_LEVELS[extractValueFromMaxVector('UI', maxVec)]!;
    distAc =
      AC_LEVELS[effectiveMetric(selected, 'AC')]! -
      AC_LEVELS[extractValueFromMaxVector('AC', maxVec)]!;
    distAt =
      AT_LEVELS[effectiveMetric(selected, 'AT')]! -
      AT_LEVELS[extractValueFromMaxVector('AT', maxVec)]!;
    distVc =
      VC_LEVELS[effectiveMetric(selected, 'VC')]! -
      VC_LEVELS[extractValueFromMaxVector('VC', maxVec)]!;
    distVi =
      VI_LEVELS[effectiveMetric(selected, 'VI')]! -
      VI_LEVELS[extractValueFromMaxVector('VI', maxVec)]!;
    distVa =
      VA_LEVELS[effectiveMetric(selected, 'VA')]! -
      VA_LEVELS[extractValueFromMaxVector('VA', maxVec)]!;
    distSc =
      SC_LEVELS[effectiveMetric(selected, 'SC')]! -
      SC_LEVELS[extractValueFromMaxVector('SC', maxVec)]!;
    distSi =
      SI_LEVELS[effectiveMetric(selected, 'SI')]! -
      SI_LEVELS[extractValueFromMaxVector('SI', maxVec)]!;
    distSa =
      SA_LEVELS[effectiveMetric(selected, 'SA')]! -
      SA_LEVELS[extractValueFromMaxVector('SA', maxVec)]!;
    distCr =
      CR_LEVELS[effectiveMetric(selected, 'CR')]! -
      CR_LEVELS[extractValueFromMaxVector('CR', maxVec)]!;
    distIr =
      IR_LEVELS[effectiveMetric(selected, 'IR')]! -
      IR_LEVELS[extractValueFromMaxVector('IR', maxVec)]!;
    distAr =
      AR_LEVELS[effectiveMetric(selected, 'AR')]! -
      AR_LEVELS[extractValueFromMaxVector('AR', maxVec)]!;

    if (
      [
        distAv,
        distPr,
        distUi,
        distAc,
        distAt,
        distVc,
        distVi,
        distVa,
        distSc,
        distSi,
        distSa,
        distCr,
        distIr,
        distAr,
      ].some((d) => d < 0)
    ) {
      continue;
    }
    break;
  }

  const currentDistEq1 = distAv + distPr + distUi;
  const currentDistEq2 = distAc + distAt;
  const currentDistEq3Eq6 = distVc + distVi + distVa + distCr + distIr + distAr;
  const currentDistEq4 = distSc + distSi + distSa;

  const step = 0.1;
  const availEq1 = value - scoreEq1Next;
  const availEq2 = value - scoreEq2Next;
  const availEq3Eq6 = value - scoreEq3Eq6Next;
  const availEq4 = value - scoreEq4Next;
  const availEq5 = value - scoreEq5Next;

  const maxSevEq1 = MAX_SEVERITY.eq1[eq1]! * step;
  const maxSevEq2 = MAX_SEVERITY.eq2[eq2]! * step;
  const maxSevEq3Eq6 = MAX_SEVERITY.eq3eq6[eq3]![eq6]! * step;
  const maxSevEq4 = MAX_SEVERITY.eq4[eq4]! * step;

  let nExistingLower = 0;
  let normEq1 = 0;
  let normEq2 = 0;
  let normEq3Eq6 = 0;
  let normEq4 = 0;
  const normEq5 = 0;

  if (!Number.isNaN(availEq1)) {
    nExistingLower += 1;
    normEq1 = availEq1 * (currentDistEq1 / maxSevEq1);
  }
  if (!Number.isNaN(availEq2)) {
    nExistingLower += 1;
    normEq2 = availEq2 * (currentDistEq2 / maxSevEq2);
  }
  if (!Number.isNaN(availEq3Eq6)) {
    nExistingLower += 1;
    normEq3Eq6 = availEq3Eq6 * (currentDistEq3Eq6 / maxSevEq3Eq6);
  }
  if (!Number.isNaN(availEq4)) {
    nExistingLower += 1;
    normEq4 = availEq4 * (currentDistEq4 / maxSevEq4);
  }
  if (!Number.isNaN(availEq5)) {
    nExistingLower += 1;
  }

  const meanDistance =
    nExistingLower === 0
      ? 0
      : (normEq1 + normEq2 + normEq3Eq6 + normEq4 + normEq5) / nExistingLower;

  value -= meanDistance;
  if (value < 0) {
    value = 0.0;
  }
  if (value > 10) {
    value = 10.0;
  }
  return Math.round(value * 10) / 10;
}
