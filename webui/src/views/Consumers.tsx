import type { ConsumerRecord, ProviderRelay } from "@paranoiac/key-provider";
import { useState } from "preact/hooks";
import { Button } from "primereact/button";
import { Column } from "primereact/column";
import { DataTable } from "primereact/datatable";
import { Message } from "primereact/message";
import { type Session, updateVault } from "../lib/session";
import { errMsg } from "../lib/ui";

/** Enrolled consumers, the line a new consumer runs to enroll, and revocation. */
export function Consumers(
  { session, relay, onChange }: { session: Session; relay: ProviderRelay; onChange: () => void },
) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string>();
  const enrollCmd =
    `paranoiac register --relay ${location.origin} --provider ${session.vault.identity.providerId} --label NAME`;

  async function revoke(c: ConsumerRecord) {
    setBusy(true);
    setError(undefined);
    try {
      // Best-effort at the relay; the local drop is what stops us honouring it.
      await relay.revokeConsumer(c.consumerId).catch(() => {});
      await updateVault(session, (v) => {
        v.consumers = v.consumers.filter((x) => x.consumerId !== c.consumerId);
      });
      onChange();
    } catch (e) {
      setError(errMsg(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="flex flex-column gap-3">
      <div>
        <p className="mt-0">Enroll a consumer by running this on its machine:</p>
        <code className="block p-2 surface-100 overflow-x-auto">{enrollCmd}</code>
        <p className="mb-0">
          It prints a fingerprint and waits; approve it in the Inbox only if the fingerprints match.
        </p>
      </div>
      {error && <Message severity="error" text={error} />}
      <DataTable value={session.vault.consumers} emptyMessage="No consumers enrolled yet.">
        <Column field="label" header="Label" />
        <Column field="consumerId" header="ID" />
        <Column field="enrolledAt" header="Enrolled" />
        <Column
          header="Actions"
          body={(c: ConsumerRecord) => (
            <Button
              label="Revoke"
              icon="pi pi-trash"
              severity="danger"
              text
              loading={busy}
              onClick={() => revoke(c)}
            />
          )}
        />
      </DataTable>
    </div>
  );
}
