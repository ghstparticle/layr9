/**
 * Stateful `fast-check` model test for `AgentDO` sticky taint, run against a real SQLite
 * Durable Object. An agent DID must stay tainted while any of its rows is tainted and
 * unexpired, whichever `layr0-session` value is asked about.
 */

import { env } from "cloudflare:workers";
import fc from "fast-check";
import { describe, expect, it } from "vitest";
import {
  COARSE_DID_SESSION_KEY,
  formatAgentSessionKey,
  UNSCOPED_DID_SESSION_KEY,
} from "../../src/do/agent.ts";

type AgentStub = ReturnType<typeof env.AGENT_DO.get>;

interface TaintModel {
  now: number;
  sends: number;
  readonly rows: Map<string, { readonly tainted: boolean; readonly expiresAt: number }>;
}

function isRowTainted(model: TaintModel, key: string): boolean {
  const row = model.rows.get(key);
  return row !== undefined && row.tainted && row.expiresAt > model.now;
}

function isDidTainted(model: TaintModel): boolean {
  return [...model.rows.keys()].some((key) => isRowTainted(model, key));
}

type TaintCommand = fc.AsyncCommand<TaintModel, AgentStub>;

function command(label: string, run: TaintCommand["run"]): TaintCommand {
  return { check: () => true, run, toString: () => label };
}

const markCommand = (key: string, ttl: number): TaintCommand =>
  command(`mark(${key}, ttl=${ttl})`, async (model, agent) => {
    const marked = await agent.markTainted(key, model.now, ttl);
    const unscoped = key === COARSE_DID_SESSION_KEY || key === UNSCOPED_DID_SESSION_KEY;
    for (const row of [COARSE_DID_SESSION_KEY, unscoped ? UNSCOPED_DID_SESSION_KEY : key]) {
      // A row's expiry never moves earlier, even when it is re-marked after an owner clear.
      const expiresAt = Math.max(model.rows.get(row)?.expiresAt ?? 0, model.now + ttl);
      model.rows.set(row, { tainted: true, expiresAt });
    }
    expect(marked.tainted).toBe(true);
  });

const clearCommand = (key: string): TaintCommand =>
  command(`ownerClear(${key})`, async (model, agent) => {
    await agent.ownerClearTaint(key, "owner", model.now);
    for (const target of key === COARSE_DID_SESSION_KEY ? [key, UNSCOPED_DID_SESSION_KEY] : [key]) {
      const row = model.rows.get(target);
      if (row !== undefined) model.rows.set(target, { ...row, tainted: false });
    }
  });

const advanceCommand = (secs: number): TaintCommand =>
  command(`advance(${secs})`, (model) => {
    model.now += secs;
    return Promise.resolve();
  });

const checkCommand = (key: string): TaintCommand =>
  command(`check(${key})`, async (model, agent) => {
    const status = await agent.getTaintStatus(key, model.now);
    expect({
      tainted: status.tainted,
      coarse: status.coarseTainted,
      session: status.sessionTainted,
      unscoped: status.unscopedTainted,
    }).toEqual({
      tainted: isDidTainted(model),
      coarse: isDidTainted(model),
      session: isRowTainted(model, key),
      unscoped: isRowTainted(model, UNSCOPED_DID_SESSION_KEY),
    });
  });

const reserveCommand = (key: string): TaintCommand =>
  command(`checkAndReserve(${key})`, async (model, agent) => {
    model.sends += 1;
    const reservation = await agent.checkAndReserve(key, model.now, `digest-${model.sends}`);
    expect(reservation.tainted).toBe(isDidTainted(model));
  });

describe("AgentDO sticky taint state machine (workerd)", () => {
  it("the DID is tainted exactly while any unexpired tainted row exists", async () => {
    const sessionKeyArb = fc
      .constantFrom("A", "B", "C", COARSE_DID_SESSION_KEY)
      .map((raw) => formatAgentSessionKey(raw));
    const keyArb = fc.oneof(
      { weight: 3, arbitrary: sessionKeyArb },
      { weight: 2, arbitrary: fc.constantFrom(COARSE_DID_SESSION_KEY, UNSCOPED_DID_SESSION_KEY) },
    );
    // Small, overlapping ranges make exact-expiry boundaries common.
    const secsArb = fc.integer({ min: 1, max: 6 });
    let runs = 0;

    await fc.assert(
      fc.asyncProperty(
        fc.commands(
          [
            fc.tuple(keyArb, secsArb).map(([key, ttl]) => markCommand(key, ttl)),
            keyArb.map(clearCommand),
            secsArb.map(advanceCommand),
            keyArb.map(checkCommand),
            keyArb.map(reserveCommand),
          ],
          { maxCommands: 30, size: "max" },
        ),
        async (commands) => {
          runs += 1;
          const agent = env.AGENT_DO.get(env.AGENT_DO.idFromName(`taint-model-${runs}`));
          await fc.asyncModelRun(
            () => ({
              model: { now: 1_796_740_800, sends: 0, rows: new Map() },
              real: agent,
            }),
            commands,
          );
        },
      ),
      { numRuns: 40 },
    );
  }, 30_000);
});
