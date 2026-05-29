import {
  decodeRequestPayload,
  type PendingRequest,
  type TokenRequestBody,
} from "@paranoiac/shared";
import { useEffect, useState } from "preact/hooks";
import { Button } from "primereact/button";
import { Message } from "primereact/message";
import { Panel } from "primereact/panel";
import { approveRequest, denyRequest, type VaultWi } from "../lib/flow";
import type { RelayClient } from "../lib/relay";
import type { Session } from "../lib/session";
import { errMsg, permsLabel } from "../lib/ui";

interface Entry {
  wi: VaultWi;
  item: PendingRequest;
  body: TokenRequestBody;
}

/** Pending requests across all workloads, with approve/deny (passkey already
 *  unlocked the vault). The human is the semantic gate (see doc fork C). */
export function Approvals({ session, relay }: { session: Session; relay: RelayClient }) {
  const [entries, setEntries] = useState<Entry[]>([]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string>();

  async function load() {
    setBusy(true);
    setError(undefined);
    try {
      const all: Entry[] = [];
      for (const wi of session.vault.wis) {
        if (!wi.pullToken) continue;
        const items = await relay.fetchPending(wi.wiId, wi.pullToken).catch(() =>
          [] as PendingRequest[]
        );
        for (const item of items) {
          try {
            all.push({ wi, item, body: decodeRequestPayload(item.signed.payload) });
          } catch { /* skip undecodable */ }
        }
      }
      setEntries(all);
    } catch (e) {
      setError(errMsg(e));
    } finally {
      setBusy(false);
    }
  }

  useEffect(() => {
    void load();
  }, []);

  async function decide(entry: Entry, approve: boolean) {
    setBusy(true);
    setError(undefined);
    try {
      const outcome = approve
        ? await approveRequest({ signed: entry.item.signed, vault: session.vault })
        : denyRequest(entry.item.signed);
      await relay.postOutcome(outcome, entry.wi.pullToken!);
      if (approve && outcome.status === "error") {
        setError(`GitHub mint failed: ${outcome.detail ?? "unknown"}`);
      }
      await load();
    } catch (e) {
      setError(errMsg(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="flex flex-column gap-3">
      <div className="flex justify-content-between align-items-center">
        <span>{entries.length} pending request{entries.length === 1 ? "" : "s"}</span>
        <Button label="Refresh" icon="pi pi-refresh" text loading={busy} onClick={load} />
      </div>
      {error && <Message severity="error" text={error} />}
      {entries.map((e) => {
        if (e.body.scope.provider !== "github-app") return null;
        return (
          <Panel
            key={e.body.requestId}
            header={`${e.wi.label} → ${e.body.scope.owner}/${e.body.scope.repo}`}
          >
            <ul className="list-none p-0 m-0 line-height-3">
              <li>
                <b>Permissions:</b> {permsLabel(e.body.scope.permissions)}
              </li>
              {e.body.reason && (
                <li>
                  <b>Reason:</b> {e.body.reason}
                </li>
              )}
              <li>
                <b>Source IP (W-asserted):</b> {e.item.observedIp ?? "unknown"}
              </li>
              <li>
                <b>Requested at:</b> {new Date(e.body.issuedAt * 1000).toLocaleString()}
              </li>
            </ul>
            <div className="flex gap-2 mt-3">
              <Button
                label="Approve"
                icon="pi pi-check"
                loading={busy}
                onClick={() => decide(e, true)}
              />
              <Button
                label="Deny"
                icon="pi pi-times"
                severity="danger"
                loading={busy}
                onClick={() => decide(e, false)}
              />
            </div>
          </Panel>
        );
      })}
    </div>
  );
}
