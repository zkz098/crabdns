import "@unocss/reset/tailwind.css";
import "virtual:uno.css";
import "./styles/app.css";
import { render } from "@solidjs/web";
import App from "./App";

const root = document.getElementById("root");
if (root) {
  render(() => <App />, root);
}
