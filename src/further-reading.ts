/*
 * Further reading and Related demos for the page.
 *
 * This lab draws its whole page, footer included, in TypeScript, so the two
 * blocks cannot stand in index.html between <main> and the footer. They are
 * rendered here from src/reading.json and src/related.json with exactly the
 * markup that scripts/reading-sync.mjs writes into other labs' pages. The
 * README stays a generated target of that script (package.json readingTargets).
 */
import readingRecords from "./reading.json";
import relatedLabs from "./related.json";

interface ReadingRecord {
  label: string;
  citation: string;
  doi: string | null;
  note: string;
  officialSource?: string;
  linkLabel?: string;
  noDoiReason?: string;
}

interface RelatedLab {
  id: string;
  title: string;
}

const records: ReadingRecord[] = readingRecords;
const related: RelatedLab[] = relatedLabs;

const escape = (text: string): string =>
  String(text).replace(/[&<>"']/g, (char) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[char] ?? char);

const reference = (r: ReadingRecord): { url: string; label: string } => {
  if (r.doi) return { url: `https://doi.org/${r.doi}`, label: `doi:${r.doi}` };
  if (!r.officialSource?.startsWith("https://") || !r.noDoiReason || !r.linkLabel) throw new Error(`Missing official source metadata: ${r.label}`);
  return { url: r.officialSource, label: r.linkLabel };
};

const intro = "The research papers and specifications behind this lab: where each construction comes from, the attacks and analyses that test it, and the standards it follows. Each note says what that source adds to this lab.";

export function renderFurtherReading(): string {
  const items = records.map((r) => {
    const link = reference(r);
    return `      <li><strong>${escape(r.label)}.</strong> ${escape(r.citation)} <a href="${escape(link.url)}" target="_blank" rel="noopener noreferrer">${escape(link.label)}</a>. ${escape(r.note)}</li>`;
  }).join("\n");
  return `<section id="further-reading" aria-labelledby="further-reading-title">
    <h2 id="further-reading-title">Further reading</h2>
    <p>${escape(intro)}</p>
    <ul role="list">
${items}
    </ul>
  </section>`;
}

const labUrl = (d: RelatedLab): string => `https://systemslibrarian.github.io/crypto-lab-${d.id}/`;

export function renderRelatedDemos(): string {
  return `<nav class="related-demos" aria-labelledby="related-demos-title">
    <h2 id="related-demos-title">Related demos</h2>
    <ul role="list">
${related.map((d) => `      <li><a href="${escape(labUrl(d))}">${escape(d.title)}</a></li>`).join("\n")}
    </ul>
  </nav>`;
}
