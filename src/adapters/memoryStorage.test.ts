import { Clock } from "../testing/harness.js";
import { memoryStorage } from "./memoryStorage.js";
import { storageContract } from "../testing/storageContract.js";

storageContract("memoryStorage", async () => {
  const clock = new Clock();
  return { storage: memoryStorage({ now: clock.now }), advance: (seconds) => clock.advance(seconds) };
});
