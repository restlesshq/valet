import { mkdtempSync, rmSync } from "node:fs";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";

import EmbeddedPostgres from "embedded-postgres";
import pg from "pg";

/** A port nothing is listening on, found by asking for any and giving it back. */
function freePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const server = createServer();
    server.on("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const { port } = server.address() as { port: number };
      server.close(() => resolve(port));
    });
  });
}

/** A real PostgreSQL server, from the binaries the `embedded-postgres` package carries for this
 *  machine. It keeps its files in a temporary folder and is gone when it stops. */
export async function startPostgres() {
  const folder = mkdtempSync(join(tmpdir(), "valet-postgres-"));
  const port = await freePort();
  const password = crypto.randomUUID();
  const log: string[] = [];
  const server = new EmbeddedPostgres({
    databaseDir: join(folder, "data"),
    port,
    user: "valet",
    password,
    authMethod: "scram-sha-256",
    persistent: false,
    initdbFlags: ["--encoding=UTF8", "--locale=C"],
    // Reached over TCP on this machine only, so nothing depends on where a build keeps its socket.
    // Nothing here has to outlive a crash, so it does not wait for the disk.
    postgresFlags: ["-c", "listen_addresses=127.0.0.1", "-c", "unix_socket_directories=", "-c", "fsync=off", "-c", "max_connections=200"],
    // The package's install script makes the links its Linux libraries are loaded through. The
    // tests are installed without install scripts, so the links are made here when they are missing.
    autoRehydrateSymlinks: true,
    onLog: (message) => log.push(String(message)),
    onError: (error) => log.push(String(error)),
  });
  try {
    await server.initialise();
    await server.start();
  } catch (error) {
    await server.stop().catch(() => undefined);
    rmSync(folder, { recursive: true, force: true });
    // No server means no test of the adapter, so this is a failure and never a skip.
    const reason = error instanceof Error ? error.message : "the server stopped before it was ready";
    throw new Error(`A PostgreSQL server could not be started for the tests on ${process.platform} ${process.arch}: ${reason}\n${log.slice(-20).join("")}`);
  }

  const pools: pg.Pool[] = [];
  /** A pool of its own connections. Every pool made here is closed when the server stops. */
  const pool = (over: pg.PoolConfig = {}) => {
    const made = new pg.Pool({ host: "127.0.0.1", port, user: "valet", password, database: "postgres", ...over });
    // A connection still closing when the server stops is told so by the server. With nobody
    // listening, that would be reported as a failure of whichever test happened to be running.
    made.on("error", () => undefined);
    made.on("connect", (client) => client.on("error", () => undefined));
    pools.push(made);
    return made;
  };
  return {
    pool,
    async stop() {
      await Promise.all(pools.map((made) => made.end().catch(() => undefined)));
      await server.stop();
      rmSync(folder, { recursive: true, force: true });
    },
  };
}
