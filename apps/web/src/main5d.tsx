import { createRoot } from "react-dom/client";
import { App } from "./Workbench5D";
import "./styles/base.css";

const root = document.getElementById("root");
if (!root) throw new Error("Workbench root element is missing.");
createRoot(root).render(<App />);
