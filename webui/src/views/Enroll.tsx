import { useState } from "preact/hooks";
import { Button } from "primereact/button";
import { Card } from "primereact/card";
import { InputText } from "primereact/inputtext";
import { InputTextarea } from "primereact/inputtextarea";
import { Message } from "primereact/message";
import { enroll, type Session } from "../lib/session";
import { errMsg } from "../lib/ui";

/**
 * First-run enrollment: paste the GitHub App `.pem` + App ID, create a passkey,
 * and write the PRF-encrypted vault. The PEM never leaves this device.
 */
export function Enroll({ onEnrolled }: { onEnrolled: (s: Session) => void }) {
  const [pem, setPem] = useState("");
  const [appId, setAppId] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string>();

  async function go() {
    setBusy(true);
    setError(undefined);
    try {
      onEnrolled(await enroll(pem.trim(), appId.trim()));
    } catch (e) {
      setError(errMsg(e));
    } finally {
      setBusy(false);
    }
  }

  const ready = pem.trim().length > 0 && appId.trim().length > 0;

  return (
    <Card title="Enroll this device">
      <p>
        Paste your GitHub App private key and App ID. They are encrypted with a passkey on this
        device and never sent to any server.
      </p>
      <div className="flex flex-column gap-3">
        <span className="p-float-label">
          <InputText
            id="appId"
            value={appId}
            onInput={(e) => setAppId((e.target as HTMLInputElement).value)}
          />
          <label htmlFor="appId">GitHub App ID</label>
        </span>
        <InputTextarea
          value={pem}
          onInput={(e) => setPem((e.target as HTMLTextAreaElement).value)}
          rows={8}
          placeholder="-----BEGIN RSA PRIVATE KEY-----&#10;…"
          autoResize
        />
        <Button
          label="Create passkey & encrypt"
          icon="pi pi-shield"
          disabled={!ready}
          loading={busy}
          onClick={go}
        />
        {error && <Message severity="error" text={error} />}
      </div>
    </Card>
  );
}
