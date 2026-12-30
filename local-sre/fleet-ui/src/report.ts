// Reading the AI's report (markdown) by its parts, so the page can put the answer first.

export interface Section {
  name: string; // the heading in lower case, "" for what comes before the first one
  title: string;
  body: string;
}

/** The report's markdown by its "## " headings (not the ones inside a code block). */
export function sections(src: string): Section[] {
  const out: Section[] = [{ name: "", title: "", body: "" }];
  let fence = false;
  for (const line of src.split("\n")) {
    if (/^\s*(```|~~~)/.test(line)) fence = !fence;
    const head = fence ? null : line.match(/^##\s+(.+?)\s*#*$/);
    if (head) out.push({ name: head[1].replace(/[*:]/g, "").trim().toLowerCase(), title: head[1].replace(/[*:]/g, "").trim(), body: "" });
    else out[out.length - 1].body += line + "\n";
  }
  return out.map((x) => ({ ...x, body: x.body.trim() })).filter((x) => x.body && !(x.name && /^(none|n\/a|-|nothing)\.?$/i.test(x.body)));
}

/** "**Confidence: high**. The cause…" without the first part: it is shown as a badge. */
export const withoutConfidence = (body: string) => body.replace(/^\**\s*confidence\s*:?\**\s*:?\s*\**\s*(high|medium|low)\s*\**\s*[.:,;–-]*\s*/i, "").trim();
