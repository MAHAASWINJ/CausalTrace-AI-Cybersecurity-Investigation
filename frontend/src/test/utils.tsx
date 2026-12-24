import { render } from "@testing-library/react";
import type { ReactElement } from "react";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { vi } from "vitest";
import { AuthProvider } from "@/lib/auth";

/** Route table for tests: `path` is mounted at `route`, other paths render a marker. */
export function renderWithProviders(ui: ReactElement, { route = "/ui", path = "*" } = {}) {
  return render(
    <MemoryRouter initialEntries={[route]}>
      <AuthProvider>
        <Routes>
          <Route path={path} element={ui} />
          <Route path="/login" element={<p>LOGIN PAGE</p>} />
          <Route path="/" element={<p>HOME PAGE</p>} />
          <Route path="/investigations/:id" element={<p>WORKSPACE PAGE</p>} />
        </Routes>
      </AuthProvider>
    </MemoryRouter>,
  );
}

export const user = { id: 1, email: "analyst@example.org", full_name: "Ana Lyst", role: "analyst", is_active: true, created_at: "2026-11-01T00:00:00Z" };

export function axiosError(status: number, data: unknown) {
  return Object.assign(new Error(`HTTP ${status}`), { isAxiosError: true, response: { status, data }, config: {} });
}

export function deferred<T>() {
  let resolve!: (v: T) => void;
  const promise = new Promise<T>((r) => (resolve = r));
  return { promise, resolve };
}

export const noop = vi.fn();
