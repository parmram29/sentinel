
import { PgBoss } from "pg-boss";
import { envNum, envStr } from "../01-config/env.js";
import { hasDatabase, query } from "./pool.js";

export const AUDIT_QUEUE = "audit";

export interface AuditJob {
  batchId: string;
  engagementRef: string | null;
  sourceLabel: string | null;
  payload: string;
  analystId: number | null;
}

let boss: PgBoss | null = null;
let starting: Promise<PgBoss | null> | null = null;


export async function queue(): Promise<PgBoss | null> {
  if (!hasDatabase()) return null;
  if (boss) return boss;

  
  
  starting ??= (async () => {
    const instance = new PgBoss({
      connectionString: envStr("DATABASE_URL", ""),
      
      
      schema: envStr("PGBOSS_SCHEMA", "boss"),
      
      
      max: envNum("PGBOSS_POOL_MAX", 3),
    });

    
    
    
    instance.on("error", (err) => {
      console.error("[queue] pg-boss error:", err instanceof Error ? err.message : err);
    });

    await instance.start();
    await instance.createQueue(AUDIT_QUEUE);
    boss = instance;
    return instance;
  })();

  try {
    return await starting;
  } catch (err) {
    
    
    starting = null;
    console.error(
      "[queue] could not start:",
      err instanceof Error ? err.message : err,
    );
    return null;
  }
}


const RETRY = {
  retryLimit: envNum("QUEUE_RETRY_LIMIT", 3),
  retryDelay: envNum("QUEUE_RETRY_DELAY_S", 20),
  retryBackoff: true,
  
  
  expireInSeconds: envNum("QUEUE_EXPIRE_S", 600),
} as const;


export async function enqueueAudit(job: AuditJob): Promise<string | null> {
  const b = await queue();
  if (!b) return null;
  return b.send(AUDIT_QUEUE, job, RETRY);
}


export async function workAudits(
  handler: (job: AuditJob) => Promise<void>,
): Promise<boolean> {
  const b = await queue();
  if (!b) return false;

  await b.work<AuditJob>(
    AUDIT_QUEUE,
    { localConcurrency: envNum("QUEUE_CONCURRENCY", 1) },
    async (jobs) => {
      for (const job of jobs) {
        
        
        
        await handler(job.data);
      }
    },
  );
  return true;
}


export interface QueueDepth {
  queued: number;
  active: number;
  retrying: number;
  failed: number;
  completed: number;
  live: boolean;
}

export async function queueDepth(): Promise<QueueDepth | null> {
  const b = await queue();
  if (!b) return null;

  const schema = envStr("PGBOSS_SCHEMA", "boss");
  try {
    const rows = await query<{ state: string; n: string }>(
      `SELECT state, count(*)::text AS n
         FROM ${schema}.job
        WHERE name = $1
        GROUP BY state`,
      [AUDIT_QUEUE],
    );
    const by = new Map(rows.map((r) => [r.state, Number(r.n)]));
    return {
      
      
      
      queued: by.get("created") ?? 0,
      active: by.get("active") ?? 0,
      retrying: by.get("retry") ?? 0,
      failed: by.get("failed") ?? 0,
      completed: by.get("completed") ?? 0,
      live: true,
    };
  } catch {
    const size = await b.getQueue(AUDIT_QUEUE).catch(() => null);
    return {
      queued: size?.readyCount ?? 0,
      active: size?.activeCount ?? 0,
      retrying: size?.deferredCount ?? 0,
      failed: size?.failedCount ?? 0,
      completed: size?.totalCount ?? 0,
      
      
      live: false,
    };
  }
}


export async function stopQueue(): Promise<void> {
  if (!boss) return;
  
  
  await boss.stop({ graceful: true }).catch(() => {});
  boss = null;
  starting = null;
}
