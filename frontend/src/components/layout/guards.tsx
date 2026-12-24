import type { ReactNode } from "react";
import { Navigate, useLocation } from "react-router-dom";
import { useAuth } from "@/lib/auth";
import type { Role } from "@/lib/types";
import { EmptyState, Spinner } from "../ui/primitives";
import { ShieldAlert } from "lucide-react";

export function ProtectedRoute({ children, role }: { children: ReactNode; role?: Role }) {
  const { user, loading, can } = useAuth();
  const loc = useLocation();
  if (loading) return <Spinner label="Checking session" className="h-screen" />;
  if (!user) return <Navigate to="/login" replace state={{ from: loc.pathname }} />;
  if (role && !can(role)) {
    return <EmptyState icon={<ShieldAlert />} title="Access restricted" description={`This page requires the ${role} role.`} />;
  }
  return <>{children}</>;
}

export function RequireRole({ role, children, fallback = null }: { role: Role; children: ReactNode; fallback?: ReactNode }) {
  const { can } = useAuth();
  return <>{can(role) ? children : fallback}</>;
}
