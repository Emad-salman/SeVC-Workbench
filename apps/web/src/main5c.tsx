import { createRoot } from "react-dom/client";
import { App } from "./Workbench5C";
import "./styles/base.css";

const root = document.getElementById("root");
if (!root) throw new Error("Workbench root element is missing.");
createRoot(root).render(<App />);
