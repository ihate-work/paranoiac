import type { AuditEntry } from "@paranoiac/shared";
import { useEffect, useState } from "preact/hooks";
import { Button } from "primereact/button";
import { Column } from "primereact/column";
import { DataTable } from "primereact/datatable";
import { Message } from "primereact/message";
import { Tag } from "primereact/tag";
import type { RelayClient } from "../lib/relay";
import type { Session } from "../lib/session";
import { errMsg } from "../lib/ui";

const SEVERITY: Record<string, "success" | "danger" | "warning"> = {
  issued: "success",
  denied: "warning",
  error: "danger",
};

/** Audit log across all workloads (metadata only — never a token value). */
export function Audit({ session, relay }: { session: Session; relay: RelayClient }) {
  const [rows, setRows] = useState<AuditEntry[]>([]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string>();

  async function load() {
    setBusy(true);
    setError(undefined);
    try {
      const all: AuditEntry[] = [];
      for (const wi of session.vault.wis) {
        if (!wi.pullToken) continue;
        all.push(...await relay.audit(wi.wiId, wi.pullToken, 50).catch(() => [] as AuditEntry[]));
      }
      all.sort((a, b) => b.id - a.id);
      setRows(all);
    } catch (e) {
      setError(errMsg(e));
    } finally {
      setBusy(false);
    }
  }

  useEffect(() => {
    void load();
  }, []);

  const scopeCell = (r: AuditEntry) =>
    r.scope.provider === "github-app" ? `${r.scope.owner}/${r.scope.repo}` : r.scope.provider;

  return (
    <div className="flex flex-column gap-3">
      <div className="flex justify-content-end">
        <Button label="Refresh" icon="pi pi-refresh" text loading={busy} onClick={load} />
      </div>
      {error && <Message severity="error" text={error} />}
      <DataTable value={rows} emptyMessage="No audit entries." paginator rows={10}>
        <Column field="createdAt" header="When" />
        <Column field="label" header="Workload" />
        <Column header="Scope" body={scopeCell} />
        <Column
          header="Outcome"
          body={(r: AuditEntry) => <Tag value={r.outcome} severity={SEVERITY[r.outcome]} />}
        />
        <Column field="observedIp" header="IP" />
      </DataTable>
    </div>
  );
}
