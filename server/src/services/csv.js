// csv.js - turns a bulk job into a CSV file that is safe to open in Excel.
//
// The danger: "CSV injection" (also called formula injection). If a cell
// starts with = + - or @, Excel and Google Sheets treat it as a FORMULA, and
// a formula can run commands or send data away. Attackers control what is in
// the threat-intel data (and what people paste into the tool), so we never
// trust a cell.
//
// The rules (PLAN section 7):
//  - A cell that starts with = + - @ (or a tab or carriage return) gets a
//    ' in front. Spreadsheets then show it as plain text.
//  - EVERY field is put in double quotes, and a " inside a field is doubled
//    (""), so commas and line breaks inside a cell can't create new columns
//    or rows.
//  - Lines end with \r\n, the CSV standard (RFC 4180).
//  - The file starts with a UTF-8 "byte order mark", so Excel reads accented
//    and other non-English letters correctly.
//
// IOCs are written twice: as the real value and defanged (evil[.]com). The
// defanged column can be pasted into a report or chat without making a
// clickable link.

import { SOURCES } from '../sources/index.js';
import { defang } from '../ioc/defang.js';

/** Makes Excel open the file as UTF-8. */
export const UTF8_BOM = '\uFEFF';

/** First characters that make a spreadsheet treat a cell as a formula. */
const FORMULA_START = /^[=+\-@\t\r]/;

/** How many reasons go into the "reasons" column. */
export const MAX_REASONS = 3;

/** One cell: neutralise formulas, then quote. null/undefined become an empty cell. */
export function csvCell(value) {
  if (value === null || value === undefined) return '""';
  let text = String(value);
  if (FORMULA_START.test(text)) text = `'${text}`;
  return `"${text.replace(/"/g, '""')}"`;
}

/** Rows (arrays of values) -> the whole CSV text, with the BOM. */
export function toCsv(rows) {
  return UTF8_BOM + rows.map((row) => row.map(csvCell).join(',')).join('\r\n') + '\r\n';
}

/** The column names. Each source gets its own status and score columns. */
export function jobCsvHeader(sources = SOURCES) {
  return [
    'input',
    'ioc',
    'ioc_defanged',
    'type',
    'row_status',
    'verdict',
    'risk_score',
    'confidence',
    ...sources.flatMap((s) => [`${s.id}_status`, `${s.id}_score`]),
    'reasons',
    'error',
    'checked_at',
  ];
}

/** One row for one job item (a view item from services/jobs.js). */
function jobCsvRow(item, sources) {
  const r = item.result;
  const bySource = new Map((r?.sources ?? []).map((s) => [s.source, s]));
  return [
    item.input,
    r?.ioc.value ?? null,
    r ? defang(r.ioc.value) : null,
    r?.ioc.type ?? null,
    item.status,
    r?.verdict ?? null,
    r?.riskScore ?? null,
    r?.confidence ?? null,
    ...sources.flatMap((s) => [bySource.get(s.id)?.status ?? null, bySource.get(s.id)?.score ?? null]),
    r ? r.reasons.slice(0, MAX_REASONS).join(' | ') : null,
    item.error?.message ?? null,
    r?.generatedAt ?? null,
  ];
}

/**
 * A bulk job (as GET /api/jobs/:id returns it) -> CSV text.
 * Works on an unfinished job too: rows not looked up yet say "pending".
 */
export function jobToCsv(job, sources = SOURCES) {
  return toCsv([jobCsvHeader(sources), ...job.items.map((item) => jobCsvRow(item, sources))]);
}
