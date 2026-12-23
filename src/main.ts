import "../styles/main.css";
import { mountMcElieceChallenge } from "./student-challenge";
import { initUi } from "./ui";

const app = document.querySelector<HTMLDivElement>("#app");

if (!app) {
  throw new Error("App root not found");
}

function openChallenge(): void {
  const challenge = document.getElementById("challenge");
  if (!challenge) throw new Error("Challenge section not found");
  mountMcElieceChallenge(challenge);

  // initUi draws the panel's place, so the browser could not scroll to a #challenge link by itself.
  // Earlier Challenge links in the Crypto Lab catalog used the two other names.
  const followLink = (): void => {
    if (!["#challenge", "#student-adversary", "#attack-challenge"].includes(location.hash)) return;
    history.replaceState(null, "", `${location.pathname}${location.search}#challenge`);
    challenge.scrollIntoView({ block: "start" });
  };
  followLink();
  window.addEventListener("hashchange", followLink);
}

/**
 * The exhibit strip. initUi draws the panels, so a link that opened the page on
 * one of them (#panel-3) is followed once they exist; the link of the panel
 * being read is marked aria-current and underlined.
 */
function followExhibitStrip(): void {
  const links = [...document.querySelectorAll<HTMLAnchorElement>(".exhibit-strip-item")];
  const targets = links.map((link) => document.getElementById(decodeURIComponent(link.hash.slice(1))));

  const opened = decodeURIComponent(location.hash.slice(1));
  if (opened !== "challenge" && links.some((link) => link.hash === `#${opened}`)) {
    document.getElementById(opened)?.scrollIntoView({ block: "start" });
  }

  let frame = 0;
  const markCurrent = (): void => {
    frame = 0;
    // A panel is current once its top has passed just under the sticky top bar.
    const line = (document.querySelector(".cl-topbar")?.getBoundingClientRect().bottom ?? 0) + 32;
    let current = -1;
    targets.forEach((target, i) => {
      if (target && target.getBoundingClientRect().top <= line) current = i;
    });
    // Past the end of the Challenge (Further reading and below), no cell is current.
    const last = targets[targets.length - 1];
    if (current === targets.length - 1 && last && last.getBoundingClientRect().bottom < line) current = -1;
    links.forEach((link, i) => {
      if (i === current) link.setAttribute("aria-current", "true");
      else link.removeAttribute("aria-current");
    });
  };
  window.addEventListener("scroll", () => {
    if (!frame) frame = requestAnimationFrame(markCurrent);
  }, { passive: true });
  window.addEventListener("resize", markCurrent);
  markCurrent();
}

initUi(app).then(() => {
  openChallenge();
  followExhibitStrip();
}, (error: unknown) => {
  const message = error instanceof Error ? error.message : "Unknown startup error";
  const p = document.createElement("p");
  p.setAttribute("role", "alert");
  p.textContent = `Failed to initialize demo: ${message}`;
  app.replaceChildren(p);
});
