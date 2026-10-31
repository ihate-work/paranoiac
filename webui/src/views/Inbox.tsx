import {
  approve,
  deny,
  fingerprint,
  type VerifiedRequest,
  verifyPending,
} from "@paranoiac/key-provider";
import type { ProviderRelay } from "@paranoiac/key-provider";
import type { PendingEnrollment } from "@paranoiac/shared";
import { useEffect, useRef, useState } from "preact/hooks";
import { Button } from "primereact/button";
import { Message } from "primereact/message";
import { Panel } from "primereact/panel";
import { approveEnrollmentFor, denyEnrollment, providerRegistry } from "../lib/flow";
import { type Session, updateVault } from "../lib/session";
import { errMsg, permsLabel } from "../lib/ui";

const POLL_MS = 5000;

interface EnrollEntry {
  e: PendingEnrollment;
  fingerprint: string;
}

/**
 * Everything awaiting this provider, in one list: enrollments (compare the
 * fingerprint with the one the consumer printed) and token requests. The
 * passkey that unlocked the vault is the human gate; nothing here is automatic.
 */
export function Inbox(
  { session, relay, onChange }: { session: Session; relay: ProviderRelay; onChange: () => void },
) {
  const [enrollments, setEnrollments] = useState<EnrollEntry[]>([]);
  const [requests, setRequests] = useState<VerifiedRequest[]>([]);
  const [dropped, setDropped] = useState(0);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string>();
  const [note, setNote] = useState<string>();
  const alive = useRef(true);

  async function load() {
    try {
      const p = await relay.pending(0);
      const reqs: VerifiedRequest[] = [];
      let bad = 0;
      for (const r of p.requests) {
        const v = await verifyPending(r, session.vault.consumers);
        if (v.ok) reqs.push(v.request);
        else bad++;
      }
      const enr = await Promise.all(
        p.enrollments.map(async (e) => ({ e, fingerprint: await fingerprint(e.publicKey) })),
      );
      if (!alive.current) return;
      setRequests(reqs);
      setEnrollments(enr);
      setDropped(bad);
      setError(undefined);
    } catch (e) {
      if (alive.current) setError(errMsg(e));
    }
  }

  useEffect(() => {
    alive.current = true;
    void load();
    const t = setInterval(load, POLL_MS);
    return () => {
      alive.current = false;
      clearInterval(t);
    };
  }, []);

  async function run(fn: () => Promise<string | void>) {
    setBusy(true);
    setError(undefined);
    setNote(undefined);
    try {
      const msg = await fn();
      if (msg) setNote(msg);
      await load();
    } catch (e) {
      setError(errMsg(e));
    } finally {
      setBusy(false);
    }
  }

  const approveEnroll = ({ e }: EnrollEntry) =>
    run(async () => {
      const { consumer, decision } = await approveEnrollmentFor(session.vault, e);
      // Persist the PSK before telling the relay (see approveEnrollmentFor).
      await updateVault(session, (v) => v.consumers.push(consumer));
      try {
        await relay.decideEnrollment(decision);
      } catch (err) {
        await updateVault(session, (v) => {
          v.consumers = v.consumers.filter((c) => c.consumerId !== consumer.consumerId);
        });
        throw err;
      }
      onChange();
      return `enrolled "${e.label}" as ${consumer.consumerId}`;
    });

  const denyEnroll = ({ e }: EnrollEntry) =>
    run(async () => {
      await relay.decideEnrollment(denyEnrollment(e));
    });

  const decide = (r: VerifiedRequest, ok: boolean) =>
    run(async () => {
      const outcome = ok ? await approve(r, providerRegistry(session.vault)) : deny(r);
      await relay.postOutcome(outcome);
      if (outcome.status === "error") return `mint failed: ${outcome.detail ?? "unknown"}`;
    });

  const count = enrollments.length + requests.length;
  return (
    <div className="flex flex-column gap-3">
      <div className="flex justify-content-between align-items-center">
        <span>{count} waiting</span>
        <Button label="Refresh" icon="pi pi-refresh" text loading={busy} onClick={load} />
      </div>
      {error && <Message severity="error" text={error} />}
      {note && <Message severity="info" text={note} />}
      {dropped > 0 && (
        <Message
          severity="warn"
          text={`${dropped} request(s) failed verification (unknown consumer, bad MAC or stale) and are hidden.`}
        />
      )}
      {enrollments.map((x) => (
        <Panel key={x.e.enrollId} header={`Enrollment: "${x.e.label}"`}>
          <p className="m-0 mb-2">
            Approve only if the consumer printed this same fingerprint:
          </p>
          <code className="text-xl">{x.fingerprint}</code>
          <ul className="list-none p-0 mt-3 mb-0 line-height-3">
            <li>
              <b>Source IP (W-asserted):</b> {x.e.observedIp ?? "unknown"}
            </li>
            <li>
              <b>Requested at:</b> {new Date(x.e.receivedAt * 1000).toLocaleString()}
            </li>
          </ul>
          <div className="flex gap-2 mt-3">
            <Button
              label="Approve"
              icon="pi pi-check"
              loading={busy}
              onClick={() => approveEnroll(x)}
            />
            <Button
              label="Deny"
              icon="pi pi-times"
              severity="danger"
              loading={busy}
              onClick={() => denyEnroll(x)}
            />
          </div>
        </Panel>
      ))}
      {requests.map((r) => {
        const scope = r.body.scope;
        if (scope.provider !== "github-app") return null;
        return (
          <Panel
            key={r.body.requestId}
            header={`${r.consumer.label} → ${scope.owner}/${scope.repo}`}
          >
            <ul className="list-none p-0 m-0 line-height-3">
              <li>
                <b>Permissions:</b> {permsLabel(scope.permissions)}
              </li>
              {r.body.reason && (
                <li>
                  <b>Reason:</b> {r.body.reason}
                </li>
              )}
              <li>
                <b>Source IP (W-asserted):</b> {r.observedIp ?? "unknown"}
              </li>
              <li>
                <b>Requested at:</b> {new Date(r.body.issuedAt * 1000).toLocaleString()}
              </li>
            </ul>
            <div className="flex gap-2 mt-3">
              <Button
                label="Approve"
                icon="pi pi-check"
                loading={busy}
                onClick={() => decide(r, true)}
              />
              <Button
                label="Deny"
                icon="pi pi-times"
                severity="danger"
                loading={busy}
                onClick={() => decide(r, false)}
              />
            </div>
          </Panel>
        );
      })}
    </div>
  );
}
