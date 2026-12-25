import { MongoClient } from "mongodb";
import { MongoMemoryReplSet } from "mongodb-memory-server-core";

/** A real MongoDB, as a replica set of one: what hosted MongoDB is, and what `majority` is about. */
export async function startMongo() {
  const server = await MongoMemoryReplSet.create({
    binary: { version: "7.0.29" },
    replSet: { count: 1, args: ["--setParameter", "ttlMonitorEnabled=false", "--setParameter", "ttlMonitorSleepSecs=1"] },
  });
  const client = await new MongoClient(server.getUri()).connect();
  // The tests' clock is not today's, so expired documents are removed only once a test asks for it.
  const removeExpired = () => client.db("admin").command({ setParameter: 1, ttlMonitorEnabled: true });
  return {
    client,
    uri: server.getUri(),
    removeExpired,
    async stop() {
      await client.close();
      await server.stop();
    },
  };
}
