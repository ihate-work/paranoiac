import { useState } from "preact/hooks";
import { Button } from "primereact/button";
import { Column } from "primereact/column";
import { DataTable } from "primereact/datatable";
import { InputText } from "primereact/inputtext";
import { Message } from "primereact/message";
// Canonical WI client template (single source of truth with the bash tests).
import scriptTemplate from "../../../cli/paranoiac?raw";
import { generateWi, renderScript, type VaultWi } from "../lib/flow";
import { pushAvailable, registerServiceWorker, subscribePush } from "../lib/push";
import type { RelayClient } from "../lib/relay";
import { type Session, updateVault } from "../lib/session";
import { downloadText, errMsg } from "../lib/ui";

/** Register / revoke workload identities and download their `paranoiac` script. */
export function Workloads(
  { session, relay, onChange }: { session: Session; relay: RelayClient; onChange: () => void },
) {
  const [label, setLabel] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string>();

  async function add() {
    setBusy(true);
    setError(undefined);
    try {
      if (!pushAvailable()) {
        throw new Error(
          "This device can't subscribe to WebPush, which is needed to be notified of requests.",
        );
      }
      const wi = generateWi(label.trim());

      // Subscribe to push so W can notify this device, then register with W.
      const reg = await registerServiceWorker();
      const { publicKey } = await relay.vapidPublicKey();
      const pushSub = await subscribePush(reg, publicKey);
      const { pullToken } = await relay.registerWi(wi.wiId, wi.label, pushSub);
      wi.pullToken = pullToken;

      await updateVault(session, (v) => v.wis.push(wi));
      onChange();
      setLabel("");

      // Hand the operator the script to drop on the workload box.
      downloadText(
        "paranoiac",
        renderScript(scriptTemplate, { wiId: wi.wiId, psk: wi.psk, workerUrl: location.origin }),
      );
    } catch (e) {
      setError(errMsg(e));
    } finally {
      setBusy(false);
    }
  }

  async function revoke(wi: VaultWi) {
    setBusy(true);
    setError(undefined);
    try {
      if (wi.pullToken) await relay.revokeWi(wi.wiId, wi.pullToken).catch(() => {});
      await updateVault(session, (v) => {
        v.wis = v.wis.filter((w) => w.wiId !== wi.wiId);
      });
      onChange();
    } catch (e) {
      setError(errMsg(e));
    } finally {
      setBusy(false);
    }
  }

  function redownload(wi: VaultWi) {
    downloadText(
      "paranoiac",
      renderScript(scriptTemplate, { wiId: wi.wiId, psk: wi.psk, workerUrl: location.origin }),
    );
  }

  return (
    <div className="flex flex-column gap-3">
      <div className="flex gap-2 align-items-center">
        <InputText
          value={label}
          placeholder="label (e.g. ci-runner)"
          onInput={(e) => setLabel((e.target as HTMLInputElement).value)}
        />
        <Button
          label="Add workload"
          icon="pi pi-plus"
          disabled={!label.trim()}
          loading={busy}
          onClick={add}
        />
      </div>
      {error && <Message severity="error" text={error} />}
      <DataTable value={session.vault.wis} emptyMessage="No workloads registered yet.">
        <Column field="label" header="Label" />
        <Column field="wiId" header="ID" />
        <Column
          header="Actions"
          body={(wi: VaultWi) => (
            <div className="flex gap-2">
              <Button label="Script" icon="pi pi-download" text onClick={() => redownload(wi)} />
              <Button
                label="Revoke"
                icon="pi pi-trash"
                severity="danger"
                text
                onClick={() => revoke(wi)}
              />
            </div>
          )}
        />
      </DataTable>
    </div>
  );
}
