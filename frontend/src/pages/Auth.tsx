import { GitBranch, Network, ShieldCheck } from "lucide-react";
import { useState, type FormEvent, type ReactNode } from "react";
import { Link, Navigate, useLocation, useNavigate } from "react-router-dom";
import { toast } from "sonner";
import { Button } from "@/components/ui/button";
import { Field, Input } from "@/components/ui/primitives";
import { errorMessage } from "@/lib/api";
import { useAuth } from "@/lib/auth";

function AuthLayout({ title, subtitle, children }: { title: string; subtitle: string; children: ReactNode }) {
  return (
    <div className="grid min-h-screen lg:grid-cols-[1.1fr_1fr]">
      <section className="grid-bg relative hidden flex-col justify-between overflow-hidden border-r border-line bg-surface p-12 lg:flex">
        <div className="flex items-center gap-3">
          <img src="/favicon.svg" alt="" className="size-9" />
          <div>
            <p className="font-semibold tracking-tight">CausalTrace <span className="text-accent">AI</span></p>
            <p className="text-[10px] uppercase tracking-[0.16em] text-faint">Evidence-aware incident reconstruction</p>
          </div>
        </div>
        <div className="max-w-md">
          <h2 className="text-3xl font-semibold leading-tight tracking-tight">
            Reconstruct what happened — and show how sure you can be.
          </h2>
          <p className="mt-4 text-sm leading-relaxed text-muted">
            CausalTrace correlates heterogeneous security events into a temporal evidence graph, weighs competing
            explanations against supporting, contradictory and missing evidence, and tells you which records your
            conclusion depends on.
          </p>
          <ul className="mt-8 space-y-4 text-sm">
            {[
              [<Network key="n" />, "Temporal evidence graph", "Every relationship traceable to source events"],
              [<GitBranch key="g" />, "Competing hypotheses", "Malicious and benign explanations, scored transparently"],
              [<ShieldCheck key="s" />, "Reliability-aware", "Clock skew, duplicates and conflicts lower evidential weight"],
            ].map(([icon, t, d]) => (
              <li key={t as string} className="flex gap-3">
                <span className="mt-0.5 flex size-8 shrink-0 items-center justify-center rounded-md border border-line bg-elevated text-accent [&_svg]:size-4">{icon}</span>
                <span><span className="block font-medium">{t}</span><span className="text-muted">{d}</span></span>
              </li>
            ))}
          </ul>
        </div>
        <p className="text-[11px] text-faint">Defensive research platform. Hypotheses are not confirmed findings.</p>
      </section>
      <section className="flex items-center justify-center p-6">
        <div className="w-full max-w-sm">
          <h1 className="text-xl font-semibold tracking-tight">{title}</h1>
          <p className="mt-1 text-sm text-muted">{subtitle}</p>
          <div className="mt-8">{children}</div>
        </div>
      </section>
    </div>
  );
}

export function LoginPage() {
  const { login, user } = useAuth();
  const nav = useNavigate();
  const loc = useLocation() as { state?: { from?: string } };
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  if (user) return <Navigate to={loc.state?.from ?? "/"} replace />;

  async function submit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const u = await login(email.trim(), password);
      toast.success(`Welcome back, ${u.full_name || u.email}`);
      nav(loc.state?.from ?? "/", { replace: true });
    } catch (err) {
      setError(errorMessage(err, "Sign-in failed"));
    } finally {
      setBusy(false);
    }
  }

  return (
    <AuthLayout title="Sign in" subtitle="Access your investigation workspace.">
      <form onSubmit={submit} className="space-y-4" noValidate>
        <Field label="E-mail" htmlFor="email">
          <Input id="email" type="email" autoComplete="username" required value={email} onChange={(e) => setEmail(e.target.value)} />
        </Field>
        <Field label="Password" htmlFor="password">
          <Input id="password" type="password" autoComplete="current-password" required value={password} onChange={(e) => setPassword(e.target.value)} />
        </Field>
        {error && <p role="alert" className="rounded-md border border-critical/40 bg-critical/5 px-3 py-2 text-xs text-critical">{error}</p>}
        <Button type="submit" className="w-full" loading={busy} disabled={!email || !password}>Sign in</Button>
      </form>
      <p className="mt-6 text-center text-xs text-muted">
        No account? <Link to="/register" className="text-accent hover:underline">Create one</Link>
      </p>
    </AuthLayout>
  );
}

const PW_RULE = /^(?=.*[a-z])(?=.*[A-Z])(?=.*\d).{10,128}$/;

export function RegisterPage() {
  const { register, login, user } = useAuth();
  const nav = useNavigate();
  const [form, setForm] = useState({ name: "", email: "", password: "", confirm: "" });
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  if (user) return <Navigate to="/" replace />;

  const pwOk = PW_RULE.test(form.password);
  const match = form.password === form.confirm;

  async function submit(e: FormEvent) {
    e.preventDefault();
    if (!pwOk) return setError("Password needs 10+ characters with upper-case, lower-case and a digit.");
    if (!match) return setError("Passwords do not match.");
    setBusy(true);
    setError(null);
    try {
      await register(form.email.trim(), form.password, form.name.trim());
      await login(form.email.trim(), form.password);
      toast.success("Account created");
      nav("/", { replace: true });
    } catch (err) {
      setError(errorMessage(err, "Registration failed"));
    } finally {
      setBusy(false);
    }
  }

  return (
    <AuthLayout title="Create account" subtitle="New accounts receive the role configured by your administrator.">
      <form onSubmit={submit} className="space-y-4" noValidate>
        <Field label="Full name" htmlFor="name">
          <Input id="name" value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} autoComplete="name" />
        </Field>
        <Field label="E-mail" htmlFor="reg-email">
          <Input id="reg-email" type="email" required value={form.email} onChange={(e) => setForm({ ...form, email: e.target.value })} autoComplete="email" />
        </Field>
        <Field label="Password" htmlFor="reg-password" hint="At least 10 characters with upper-case, lower-case and a digit.">
          <Input id="reg-password" type="password" required value={form.password} onChange={(e) => setForm({ ...form, password: e.target.value })} autoComplete="new-password"
            aria-invalid={!!form.password && !pwOk} />
        </Field>
        <Field label="Confirm password" htmlFor="reg-confirm">
          <Input id="reg-confirm" type="password" required value={form.confirm} onChange={(e) => setForm({ ...form, confirm: e.target.value })} autoComplete="new-password"
            aria-invalid={!!form.confirm && !match} />
        </Field>
        {error && <p role="alert" className="rounded-md border border-critical/40 bg-critical/5 px-3 py-2 text-xs text-critical">{error}</p>}
        <Button type="submit" className="w-full" loading={busy} disabled={!form.email || !form.password}>Create account</Button>
      </form>
      <p className="mt-6 text-center text-xs text-muted">
        Already registered? <Link to="/login" className="text-accent hover:underline">Sign in</Link>
      </p>
    </AuthLayout>
  );
}
