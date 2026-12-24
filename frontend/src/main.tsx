import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { BrowserRouter } from "react-router-dom";
import { Toaster } from "sonner";
import App from "./App";
import { AuthProvider } from "./lib/auth";
import "./index.css";

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <BrowserRouter>
      <AuthProvider>
        <App />
        <Toaster theme="dark" position="bottom-right" richColors closeButton
          toastOptions={{ style: { background: "#101c31", border: "1px solid #1c2b46", color: "#e6edf7" } }} />
      </AuthProvider>
    </BrowserRouter>
  </StrictMode>,
);
