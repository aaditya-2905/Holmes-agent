import { render } from "preact";
import { App } from "./app";
import { loadMarkdown } from "./components/Markdown";
import "./styles.css";

render(<App />, document.getElementById("app")!);

// Warm the Markdown chunk once the first paint is done.
const idle = window.requestIdleCallback ?? ((cb: () => void) => window.setTimeout(cb, 300));
idle(() => void loadMarkdown());
