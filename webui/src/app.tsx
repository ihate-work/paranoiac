import { ProviderRelay } from "@paranoiac/key-provider";
import { useEffect, useState } from "preact/hooks";
import { Button } from "primereact/button";
import { Card } from "primereact/card";
import { Message } from "primereact/message";
import { TabPanel, TabView } from "primereact/tabview";
import { type Session, unlock } from "./lib/session";
import { hasVault } from "./lib/store";
import { errMsg } from "./lib/ui";
import { Audit } from "./views/Audit";
import { Consumers } from "./views/Consumers";
import { Enroll } from "./views/Enroll";
import { Inbox } from "./views/Inbox";

// Same-origin relay; in dev, vite proxies the relay paths to the Worker.
const RELAY_BASE = "";

type Phase = "loading" | "enroll" | "locked" | "ready";

export function App() {
  const [phase, setPhase] = useState<Phase>("loading");
  const [session, setSession] = useState<Session | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string>();

  useEffect(() => {
    hasVault().then((h) => setPhase(h ? "locked" : "enroll")).catch((e) => {
      setError(errMsg(e));
      setPhase("enroll");
    });
  }, []);

  // Force a re-render after an in-place vault mutation.
  const onVaultChange = () => setSession((s) => (s ? { ...s } : s));

  async function doUnlock() {
    setBusy(true);
    setError(undefined);
    try {
      setSession(await unlock());
      setPhase("ready");
    } catch (e) {
      setError(errMsg(e));
    } finally {
      setBusy(false);
    }
  }

  if (phase === "loading") return <Card title="paranoiac">Loading…</Card>;

  if (phase === "enroll") {
    return (
      <Enroll
        onEnrolled={(s) => {
          setSession(s);
          setPhase("ready");
        }}
      />
    );
  }

  if (phase === "locked") {
    return (
      <Card title="paranoiac">
        <p>Unlock the on-device vault with your passkey to approve token requests.</p>
        <Button
          label="Unlock with passkey"
          icon="pi pi-lock-open"
          loading={busy}
          onClick={doUnlock}
        />
        {error && <Message severity="error" text={error} />}
      </Card>
    );
  }

  if (!session) return <Card title="paranoiac">No session.</Card>;
  const relay = new ProviderRelay(RELAY_BASE, session.vault.pullToken);

  return (
    <Card title="paranoiac">
      <TabView>
        <TabPanel header="Inbox">
          <Inbox session={session} relay={relay} onChange={onVaultChange} />
        </TabPanel>
        <TabPanel header="Consumers">
          <Consumers session={session} relay={relay} onChange={onVaultChange} />
        </TabPanel>
        <TabPanel header="Audit">
          <Audit relay={relay} />
        </TabPanel>
      </TabView>
    </Card>
  );
}
