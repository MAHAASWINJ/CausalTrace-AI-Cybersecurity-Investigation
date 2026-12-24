import { KeyRound, UserRound } from "lucide-react";
import { useState, type FormEvent } from "react";
import { toast } from "sonner";
import { PageHeader } from "@/components/layout/AppShell";
import { Button } from "@/components/ui/button";
import { Badge, Card, CardBody, CardHeader, Field, Input, Textarea } from "@/components/ui/primitives";
import { api, errorMessage } from "@/lib/api";
import { useAuth } from "@/lib/auth";
import { fmtTime } from "@/lib/utils";

export default function ProfilePage() {
  const { user, refresh } = useAuth();
  const [profile, setProfile] = useState({ full_name: user?.full_name ?? "", bio: user?.bio ?? "" });
  const [pw, setPw] = useState({ current: "", next: "" });
  const [busy, setBusy] = useState<string | null>(null);
  if (!user) return null;

  async function saveProfile(e: FormEvent) {
    e.preventDefault();
    setBusy("profile");
    try { await api.patch("/auth/me", profile); await refresh(); toast.success("Profile updated"); }
    catch (err) { toast.error(errorMessage(err, "Update failed")); } finally { setBusy(null); }
  }
  async function changePassword(e: FormEvent) {
    e.preventDefault();
    setBusy("pw");
    try { await api.patch("/auth/me", { current_password: pw.current, new_password: pw.next }); setPw({ current: "", next: "" }); toast.success("Password changed"); }
    catch (err) { toast.error(errorMessage(err, "Password change failed")); } finally { setBusy(null); }
  }

  return (
    <div className="max-w-3xl">
      <PageHeader title="Profile" description="Your account details and credentials." />
      <Card className="mb-4">
        <CardHeader title={user.email} icon={<UserRound />} description={`Member since ${fmtTime(user.created_at, false)} · last sign-in ${fmtTime(user.last_login_at, false)}`}
          actions={<Badge tone="accent" className="capitalize">{user.role}</Badge>} />
        <CardBody>
          <form onSubmit={saveProfile} className="space-y-3">
            <Field label="Full name" htmlFor="p-name"><Input id="p-name" value={profile.full_name} onChange={(e) => setProfile({ ...profile, full_name: e.target.value })} /></Field>
            <Field label="Bio" htmlFor="p-bio"><Textarea id="p-bio" rows={3} value={profile.bio} onChange={(e) => setProfile({ ...profile, bio: e.target.value })} /></Field>
            <Button type="submit" loading={busy === "profile"}>Save profile</Button>
          </form>
        </CardBody>
      </Card>
      <Card>
        <CardHeader title="Change password" icon={<KeyRound />} description="Passwords are hashed with Argon2id." />
        <CardBody>
          <form onSubmit={changePassword} className="grid gap-3 sm:grid-cols-2">
            <Field label="Current password" htmlFor="p-cur"><Input id="p-cur" type="password" autoComplete="current-password" value={pw.current} onChange={(e) => setPw({ ...pw, current: e.target.value })} /></Field>
            <Field label="New password" htmlFor="p-new" hint="10+ characters with upper-case, lower-case and a digit"><Input id="p-new" type="password" autoComplete="new-password" value={pw.next} onChange={(e) => setPw({ ...pw, next: e.target.value })} /></Field>
            <div><Button type="submit" variant="secondary" loading={busy === "pw"} disabled={!pw.current || !pw.next}>Update password</Button></div>
          </form>
        </CardBody>
      </Card>
    </div>
  );
}
