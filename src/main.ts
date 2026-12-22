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

initUi(app).then(openChallenge, (error: unknown) => {
  const message = error instanceof Error ? error.message : "Unknown startup error";
  const p = document.createElement("p");
  p.setAttribute("role", "alert");
  p.textContent = `Failed to initialize demo: ${message}`;
  app.replaceChildren(p);
});
