
/**
 * ===========================================================================
 *  GITHUB_INSTALLATION DATA ACCESS
 * ===========================================================================
 *
 *  EDIT THIS FILE WHEN
 *    - the github_installation table (migration 240) gains a column, or
 *    - another route needs to look up or list installations.
 */
import { query, hasDatabase } from "./pool.js";

export interface GithubInstallation {
  installationId: number;
  accountLogin: string;
  analystId: number;
  installedAt: Date;
}


export async function recordInstallation(
  installationId: number,
  accountLogin: string,
  analystId: number,
): Promise<void> {
  if (!hasDatabase()) return;

  await query(
    `INSERT INTO github_installation (installation_id, account_login, analyst_id)
     VALUES ($1, $2, $3)
     ON CONFLICT ON CONSTRAINT uq_github_installation_inst_id
     DO UPDATE SET
       account_login = EXCLUDED.account_login,
       analyst_id    = EXCLUDED.analyst_id,
       removed_at    = NULL`,
    [installationId, accountLogin, analystId],
  );
}

export async function removeInstallation(installationId: number): Promise<void> {
  if (!hasDatabase()) return;

  await query(
    `UPDATE github_installation
        SET removed_at = now()
      WHERE installation_id = $1`,
    [installationId],
  );
}

export async function installationsForAnalyst(
  analystId: number,
): Promise<GithubInstallation[]> {
  if (!hasDatabase()) return [];

  const rows = await query<{
    installation_id: string;
    account_login: string;
    analyst_id: string;
    installed_at: Date;
  }>(
    `SELECT installation_id, account_login, analyst_id, installed_at
       FROM github_installation
      WHERE analyst_id = $1
        AND removed_at IS NULL
      ORDER BY installed_at DESC`,
    [analystId],
  );

  return rows.map((r) => ({
    installationId: Number(r.installation_id),
    accountLogin: r.account_login,
    analystId: Number(r.analyst_id),
    installedAt: r.installed_at,
  }));
}


export async function analystForInstallation(
  installationId: number,
): Promise<number | null> {
  if (!hasDatabase()) return null;

  const rows = await query<{ analyst_id: string }>(
    `SELECT analyst_id
       FROM github_installation
      WHERE installation_id = $1
        AND removed_at IS NULL`,
    [installationId],
  );

  return rows.length > 0 ? Number(rows[0].analyst_id) : null;
}
