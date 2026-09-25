
import { Pool, type PoolClient, type QueryResultRow } from "pg";
import { envNum, envStr } from "../01-config/env.js";

let pool: Pool | null = null;


export function db(): Pool {
  if (pool) return pool;

  pool = new Pool({
    connectionString: envStr("DATABASE_URL", ""),

    
    
    max: envNum("DB_POOL_MAX", 10),

    
    
    
    idleTimeoutMillis: envNum("DB_IDLE_TIMEOUT_MS", 30_000),

    
    
    
    connectionTimeoutMillis: envNum("DB_CONNECT_TIMEOUT_MS", 5_000),
  });

  
  
  
  
  
  pool.on("error", (err) => {
    console.error("[db] idle client error:", err.message);
  });

  return pool;
}


export function hasDatabase(): boolean {
  return envStr("DATABASE_URL", "") !== "";
}


export async function query<T extends QueryResultRow>(
  text: string,
  values: readonly unknown[] = [],
): Promise<T[]> {
  const result = await db().query<T>(text, values as unknown[]);
  return result.rows;
}


export async function transaction<T>(
  work: (client: PoolClient) => Promise<T>,
): Promise<T> {
  const client = await db().connect();
  try {
    await client.query("BEGIN");
    const result = await work(client);
    await client.query("COMMIT");
    return result;
  } catch (err) {
    
    
    
    try {
      await client.query("ROLLBACK");
    } catch {
      
    }
    throw err;
  } finally {
    client.release();
  }
}


export async function closeDatabase(): Promise<void> {
  if (!pool) return;
  await pool.end();
  pool = null;
}
